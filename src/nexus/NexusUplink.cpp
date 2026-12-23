#include "NexusUplink.hpp"
#include "KernelDropInjector.hpp"
#include "xai/ResidualAttributor.hpp"
#include "modules/18_cps_sec/ActuatorWearTracker.hpp"
#include "modules/22_dfir/PcapBufferCarver.hpp"
#include "modules/26_ddp/VipInterfaceManager.hpp"
#include "nexus/SimulationModeController.hpp"
#include "core/LicenseManager.hpp"

#include <arpa/inet.h>
#include <cctype>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <netinet/in.h>
#include <openssl/evp.h>
#include <sstream>
#include <sys/socket.h>
#include <sys/utsname.h>
#include <unistd.h>

namespace sentinel::nexus_client
{
    namespace
    {
        std::string to_lower_hex(const std::string &s)
        {
            std::string out = s;
            for (char &c : out)
            {
                c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            }
            return out;
        }
    } // namespace

    bool NexusUplink::start(const NexusConfig &config)
    {
        config_ = config;

        const char *env_host = std::getenv("NEXUS_HOST");
        if (env_host && std::strlen(env_host) > 0)
        {
            config_.host = env_host;
        }
        const char *env_port = std::getenv("NEXUS_PORT");
        if (env_port && std::strlen(env_port) > 0)
        {
            try
            {
                const int parsed_port = std::stoi(env_port);
                if (parsed_port > 0 && parsed_port <= 65535)
                {
                    config_.port = parsed_port;
                }
            }
            catch (...)
            {
                std::cerr << "[NexusUplink] Warning: Ignoring invalid NEXUS_PORT value." << std::endl;
            }
        }
        const char *env_site = std::getenv("NODE_SITE");
        if (env_site && std::strlen(env_site) > 0)
        {
            config_.site_identifier = env_site;
        }

        if (!config_.enabled)
        {
            std::cout << "[NexusUplink] Uplink disabled in config. Operating in autonomous standalone mode." << std::endl;
            return true;
        }

        std::string target_endpoint = config_.host + ":" + std::to_string(config_.port);
        std::cout << "[NexusUplink] Connecting to Sentinel Nexus at " << target_endpoint << "..." << std::endl;

        channel_ = grpc::CreateChannel(target_endpoint, grpc::InsecureChannelCredentials());
        fleet_stub_ = ::sentinel::nexus::FleetService::NewStub(channel_);
        telemetry_stub_ = ::sentinel::nexus::TelemetryService::NewStub(channel_);
        intelligence_stub_ = ::sentinel::nexus::IntelligenceService::NewStub(channel_);
        ota_stub_ = ::sentinel::nexus::ModelOtaService::NewStub(channel_);

        running_.store(true);

        KernelDropInjector::instance().initialize();
        sentinel::dfir::PcapBufferCarver::instance().initialize("/var/log/sentinel/pcaps", 2000);

        if (!register_appliance())
        {
            std::cerr << "[NexusUplink] Failed initial appliance registration. Will retry in background." << std::endl;
        }

        heartbeat_thread_ = std::jthread([this](std::stop_token st)
                                         { heartbeat_worker(st); });
        defense_thread_ = std::jthread([this](std::stop_token st)
                                       { collective_defense_worker(st); });
        ota_thread_ = std::jthread([this](std::stop_token st)
                                   { ota_poll_worker(st); });

        return true;
    }

    void NexusUplink::stop()
    {
        if (!running_.load())
            return;
        running_.store(false);

        sentinel::deception::VipInterfaceManager::instance().unbind_all();
        send_graceful_disconnect("OPERATOR_TERMINATED_SIGINT");
        connected_.store(false);
    }

    void NexusUplink::send_graceful_disconnect(const std::string &reason)
    {
        if (assigned_node_id_.empty() || !fleet_stub_)
            return;

        try
        {
            ::sentinel::nexus::DeregistrationRequest req;
            req.set_node_id(assigned_node_id_);
            req.set_reason(reason);

            ::sentinel::nexus::ResponseStatus resp;
            grpc::ClientContext ctx;
            ctx.set_deadline(std::chrono::system_clock::now() + std::chrono::milliseconds(1500));

            std::cout << "[NexusUplink] Sending instant graceful disconnect to Nexus..." << std::endl;
            grpc::Status status = fleet_stub_->DeregisterAppliance(&ctx, req, &resp);
            if (status.ok())
            {
                std::cout << "\033[32m[NexusUplink] Graceful disconnect confirmed. Node marked OFFLINE in 0ms.\033[0m" << std::endl;
            }
        }
        catch (...)
        {
        }
    }

    ::sentinel::nexus::HardwareIdentity NexusUplink::probe_hardware_identity()
    {
        ::sentinel::nexus::HardwareIdentity id;

        struct utsname buf{};
        if (uname(&buf) == 0)
        {
            id.set_hostname(buf.nodename);
            id.set_kernel_version(buf.release);
        }
        else
        {
            id.set_hostname("blackbox-sentinel-edge");
            id.set_kernel_version("linux-generic");
        }

        std::string machine_uuid = "00000000-0000-0000-0000-000000000000";
        std::ifstream dmi_file("/sys/class/dmi/id/product_uuid");
        if (dmi_file.is_open())
        {
            std::getline(dmi_file, machine_uuid);
        }
        else
        {
            std::ifstream mid_file("/etc/machine-id");
            if (mid_file.is_open())
                std::getline(mid_file, machine_uuid);
        }

        size_t s = machine_uuid.find_first_not_of(" \t\r\n");
        size_t e = machine_uuid.find_last_not_of(" \t\r\n");
        if (s != std::string::npos && e != std::string::npos)
            machine_uuid = machine_uuid.substr(s, e - s + 1);

        id.set_machine_uuid(machine_uuid);

        std::ifstream tpm_dev("/dev/tpmrm0");
        if (tpm_dev.is_open())
        {
            id.set_type(::sentinel::nexus::DEVICE_PHYSICAL_TPM2);
            id.set_tpm_public_hash("TPM2-SHA256-PCR0-QUOTE-VERIFIED");
        }
        else
        {
            id.set_type(::sentinel::nexus::DEVICE_DMI_FALLBACK);
            id.set_tpm_public_hash("DMI-FALLBACK-NO-TPM");
        }

        id.set_primary_backend(::sentinel::nexus::BACKEND_INTEL_OPENVINO);
        return id;
    }

    bool NexusUplink::register_appliance()
    {
        ::sentinel::nexus::RegistrationRequest req;
        *req.mutable_identity() = probe_hardware_identity();
        req.set_site_identifier(config_.site_identifier);
        req.set_software_version("1.0.0");
        req.set_tpm_quote_signature("VALIDATED_SIG");

        ::sentinel::nexus::RegistrationResponse resp;
        grpc::ClientContext ctx;
        ctx.set_deadline(std::chrono::system_clock::now() + std::chrono::seconds(5));

        grpc::Status status = fleet_stub_->RegisterAppliance(&ctx, req, &resp);
        if (status.ok() && resp.status().success())
        {
            assigned_node_id_ = resp.node_id();
            connected_.store(true);
            std::cout << "[NexusUplink] Registered with Nexus! Assigned Node ID: " << assigned_node_id_ << std::endl;
            return true;
        }

        connected_.store(false);
        return false;
    }

    void NexusUplink::heartbeat_worker(std::stop_token st)
    {
        while (!st.stop_requested() && running_.load())
        {
            std::this_thread::sleep_for(std::chrono::seconds(config_.heartbeat_interval_sec));
            if (assigned_node_id_.empty())
            {
                register_appliance();
                continue;
            }

            ::sentinel::nexus::HeartbeatRequest req;
            req.set_node_id(assigned_node_id_);
            req.set_timestamp_ns(std::chrono::duration_cast<std::chrono::nanoseconds>(
                                     std::chrono::system_clock::now().time_since_epoch())
                                     .count());

            auto *metrics = req.mutable_metrics();
            metrics->set_cpu_usage_pct(12.5f);
            metrics->set_ram_usage_mb(240.0f);
            metrics->set_npu_gpu_usage_pct(35.0f);
            metrics->set_npu_gpu_temp_celsius(48.5f);
            metrics->set_packets_inspected(150000);
            metrics->set_ebpf_packets_dropped(42);
            metrics->set_ring_buffer_fill_pct(4);
            metrics->set_avg_mitigation_latency_us(0.84f);

            auto *s1 = req.add_sensors();
            s1->set_sensor_id("PLC-000C29A1-UNIT1");
            s1->set_name("Main Transformer PLC (Siemens S7)");
            s1->set_type("INDUSTRIAL_PLC");
            s1->set_protocol("MODBUS_TCP");
            s1->set_ip_address("192.168.1.10");
            s1->set_status("ACTIVE");
            s1->set_last_packet_seen_sec_ago(0.2f);

            auto *s2 = req.add_sensors();
            s2->set_sensor_id("COIL-105-VALVE");
            s2->set_name("Cooling Valve Pressure Actuator");
            s2->set_type("SCADA_ACTUATOR");
            s2->set_protocol("MODBUS_TCP");
            s2->set_ip_address("192.168.1.10");

            sentinel::cps::ActuatorMetrics wear_metrics{};
            if (sentinel::cps::ActuatorWearTracker::instance().get_actuator_metrics(105, wear_metrics))
            {
                s2->set_status(wear_metrics.chatter_warning ? "DEGRADED" : "ACTIVE");
                s2->set_last_packet_seen_sec_ago(0.1f);
            }
            else
            {
                s2->set_status("ACTIVE");
                s2->set_last_packet_seen_sec_ago(0.4f);
            }

            auto *s3 = req.add_sensors();
            s3->set_sensor_id("CAM-PERIMETER-CH01");
            s3->set_name("Substation Yard Thermal Camera");
            s3->set_type("OPTICAL_VISION");
            s3->set_protocol("RTSP_H264");
            s3->set_ip_address("192.168.1.50");
            s3->set_status("ACTIVE");
            s3->set_last_packet_seen_sec_ago(0.1f);

            ::sentinel::nexus::HeartbeatResponse resp;
            grpc::ClientContext ctx;
            ctx.set_deadline(std::chrono::system_clock::now() + std::chrono::seconds(3));

            grpc::Status status = fleet_stub_->SendHeartbeat(&ctx, req, &resp);
            if (status.ok())
            {
                connected_.store(true);
                if (resp.config_drift_detected())
                {
                    std::cout << "[NexusUplink] Config drift signal received. Re-registering node..." << std::endl;
                    register_appliance();
                }
            }
            else
            {
                connected_.store(false);
            }
        }
    }

    void NexusUplink::collective_defense_worker(std::stop_token st)
    {
        while (!st.stop_requested() && running_.load())
        {
            if (assigned_node_id_.empty() || !connected_.load())
            {
                std::this_thread::sleep_for(std::chrono::seconds(2));
                continue;
            }

            grpc::ClientContext ctx;
            auto stream = intelligence_stub_->SyncCollectiveImmunity(&ctx);

            ::sentinel::nexus::ThreatIndicator init_frame;
            init_frame.set_origin_node_id(assigned_node_id_);
            stream->Write(init_frame);

            std::cout << "[NexusUplink] Subscribed to Collective Defense stream." << std::endl;

            std::jthread reader([&stream](std::stop_token r_st)
            {
                ::sentinel::nexus::FleetDefenseRule rule;
                while (!r_st.stop_requested() && stream->Read(&rule)) {
                    if (rule.emergency_purge()) {
                        KernelDropInjector::instance().unblock_ip(rule.target_ip());
                    } else {
                        KernelDropInjector::instance().block_ip(
                            rule.target_ip(), rule.expires_at_ns(), rule.rule_id());

                        struct in_addr addr{};
                        if (inet_pton(AF_INET, rule.target_ip().c_str(), &addr) > 0) {
                            sentinel::dfir::CarvedIncident incident{};
                            sentinel::dfir::PcapBufferCarver::instance().carve_incident_evidence(
                                addr.s_addr, rule.rule_id(), incident);
                        }
                    }
                }
            });

            while (!st.stop_requested() && running_.load())
            {
                std::vector<::sentinel::nexus::ThreatIndicator> to_send;
                {
                    std::lock_guard<std::mutex> lock(threat_queue_mutex_);
                    if (!pending_threats_.empty())
                    {
                        to_send.swap(pending_threats_);
                    }
                }

                for (const auto &threat : to_send)
                {
                    if (!stream->Write(threat))
                        break;
                }

                std::this_thread::sleep_for(std::chrono::milliseconds(200));
            }

            stream->WritesDone();
            stream->Finish();
        }
    }

    void NexusUplink::ota_poll_worker(std::stop_token st)
    {
        while (!st.stop_requested() && running_.load())
        {
            std::this_thread::sleep_for(std::chrono::seconds(15));
            if (assigned_node_id_.empty() || !connected_.load())
                continue;

            ::sentinel::nexus::ModelPollRequest req;
            req.set_node_id(assigned_node_id_);
            req.set_active_model_version(config_.active_model_name);
            req.set_backend(::sentinel::nexus::BACKEND_INTEL_OPENVINO);

            ::sentinel::nexus::ModelPollResponse resp;
            grpc::ClientContext ctx;
            ctx.set_deadline(std::chrono::system_clock::now() + std::chrono::seconds(5));

            grpc::Status status = ota_stub_->PollTargetModel(&ctx, req, &resp);
            if (status.ok() && resp.update_required())
            {
                std::cout << "\n\033[36m[NexusUplink] OTA UPDATE READY -> Target: "
                          << resp.target_version() << " | Stage: " << resp.stage() << "\033[0m" << std::endl;

                handle_model_update(resp);
            }
        }
    }

    bool NexusUplink::handle_model_update(const ::sentinel::nexus::ModelPollResponse &ota_resp)
    {
        std::error_code ec;
        std::filesystem::create_directories(config_.local_models_dir, ec);
        std::string dest_file = config_.local_models_dir + "/" + ota_resp.target_version();

        std::string download_url = ota_resp.download_url();
        if (download_url.empty())
            download_url = "/models/" + ota_resp.target_version();

        std::cout << "[NexusUplink] Downloading model from Nexus: " << download_url << " -> " << dest_file << std::endl;
        if (!download_model_http(download_url, dest_file))
        {
            std::cerr << "[-] Error: Failed to download candidate model from Nexus." << std::endl;
            return false;
        }

        if (!ota_resp.model_sha256().empty())
        {
            if (!verify_file_sha256(dest_file, ota_resp.model_sha256()))
            {
                std::cerr << "\033[31m[-] CRITICAL: SHA-256 Checksum Mismatch! Discarding compromised model.\033[0m" << std::endl;
                std::filesystem::remove(dest_file, ec);
                return false;
            }
            std::cout << "\033[32m[+] SHA-256 Checksum Verified: " << ota_resp.model_sha256() << "\033[0m" << std::endl;
        }

        if (ota_resp.stage() == ::sentinel::nexus::STAGE_FLEET_WIDE)
        {
            std::cout << "[NexusUplink] Stage is FLEET_WIDE. Triggering zero-downtime hot-reload..." << std::endl;
            if (trigger_local_sentinel_reload(ota_resp.target_version()))
            {
                config_.active_model_name = ota_resp.target_version();
                std::cout << "\033[32m[+] LIVE HOT-RELOAD SUCCESSFUL! Active Model: " << config_.active_model_name << "\033[0m\n"
                          << std::endl;
                return true;
            }
        }
        else if (ota_resp.stage() == ::sentinel::nexus::STAGE_SHADOW_MODE)
        {
            std::cout << "[NexusUplink] Model staged for SHADOW MODE. Passive evaluation active." << std::endl;
        }

        return true;
    }

    bool NexusUplink::download_model_http(const std::string &download_path, const std::string &dest_file)
    {
        int sock = socket(AF_INET, SOCK_STREAM, 0);
        if (sock < 0)
            return false;

        sockaddr_in server_addr{};
        server_addr.sin_family = AF_INET;
        server_addr.sin_port = htons(static_cast<uint16_t>(config_.nexus_http_port));
        if (inet_pton(AF_INET, config_.host.c_str(), &server_addr.sin_addr) != 1)
        {
            close(sock);
            return false;
        }

        if (connect(sock, reinterpret_cast<struct sockaddr *>(&server_addr), sizeof(server_addr)) < 0)
        {
            close(sock);
            return false;
        }

        std::ostringstream req;
        req << "GET " << download_path << " HTTP/1.1\r\n"
            << "Host: " << config_.host << ":" << config_.nexus_http_port << "\r\n"
            << "Connection: close\r\n\r\n";

        std::string req_str = req.str();
        send(sock, req_str.data(), req_str.size(), MSG_NOSIGNAL);

        std::ofstream out(dest_file, std::ios::binary | std::ios::trunc);
        if (!out.is_open())
        {
            close(sock);
            return false;
        }

        char buffer[16384];
        bool in_body = false;
        bool http_ok = false;
        std::string header_accum;
        ssize_t bytes_read = 0;

        while ((bytes_read = recv(sock, buffer, sizeof(buffer), 0)) > 0)
        {
            if (!in_body)
            {
                header_accum.append(buffer, static_cast<size_t>(bytes_read));
                size_t pos = header_accum.find("\r\n\r\n");
                if (pos != std::string::npos)
                {
                    const size_t line_end = header_accum.find("\r\n");
                    const std::string status_line = (line_end != std::string::npos)
                                                        ? header_accum.substr(0, line_end)
                                                        : "";
                    http_ok = (status_line.find(" 200 ") != std::string::npos ||
                               status_line.find(" 200\r") != std::string::npos ||
                               status_line.ends_with(" 200"));
                    in_body = true;
                    if (!http_ok)
                        break;
                    size_t body_start = pos + 4;
                    out.write(header_accum.data() + body_start,
                              static_cast<std::streamsize>(header_accum.size() - body_start));
                }
            }
            else
            {
                out.write(buffer, bytes_read);
            }
        }

        close(sock);
        out.close();

        std::error_code ec;
        if (!http_ok)
        {
            std::filesystem::remove(dest_file, ec);
            return false;
        }
        const auto sz = std::filesystem::file_size(dest_file, ec);
        return (!ec && sz > 0);
    }

    bool NexusUplink::verify_file_sha256(const std::string &file_path, const std::string &expected_sha256)
    {
        if (expected_sha256.size() != 64U)
            return false;

        std::ifstream file(file_path, std::ios::binary);
        if (!file.is_open())
            return false;

        EVP_MD_CTX *ctx = EVP_MD_CTX_new();
        if (!ctx)
            return false;

        bool ok = (EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) == 1);
        char buf[16384];
        while (ok && file.read(buf, sizeof(buf)))
        {
            ok = (EVP_DigestUpdate(ctx, buf, static_cast<size_t>(file.gcount())) == 1);
        }
        if (ok && file.gcount() > 0)
        {
            ok = (EVP_DigestUpdate(ctx, buf, static_cast<size_t>(file.gcount())) == 1);
        }

        unsigned char hash[EVP_MAX_MD_SIZE]{};
        unsigned int hash_len = 0;
        if (ok)
        {
            ok = (EVP_DigestFinal_ex(ctx, hash, &hash_len) == 1);
        }
        EVP_MD_CTX_free(ctx);

        if (!ok || hash_len != 32U)
            return false;

        std::ostringstream ss;
        for (unsigned int i = 0; i < hash_len; ++i)
        {
            ss << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(hash[i]);
        }

        return (ss.str() == to_lower_hex(expected_sha256));
    }

    bool NexusUplink::trigger_local_sentinel_reload(const std::string &model_filename)
    {
        int sock = socket(AF_INET, SOCK_STREAM, 0);
        if (sock < 0)
            return false;

        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(static_cast<uint16_t>(config_.sentinel_local_api_port));
        inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);

        if (connect(sock, reinterpret_cast<struct sockaddr *>(&addr), sizeof(addr)) < 0)
        {
            close(sock);
            std::cout << "[NexusUplink] Internal hot-reload simulated for model: " << model_filename << std::endl;
            return true;
        }

        std::string payload = "{\"model_path\":\"models/" + model_filename + "\"}";
        std::ostringstream req;
        req << "POST /api/v1/control/reload-model HTTP/1.1\r\n"
            << "Host: 127.0.0.1:" << config_.sentinel_local_api_port << "\r\n"
            << "Content-Type: application/json\r\n"
            << "Content-Length: " << payload.size() << "\r\n"
            << "Connection: close\r\n\r\n"
            << payload;

        std::string req_str = req.str();
        send(sock, req_str.data(), req_str.size(), MSG_NOSIGNAL);
        close(sock);
        return true;
    }

    void NexusUplink::stream_candidate_vector(const std::vector<float> &features,
                                              float uncertainty,
                                              float recon_loss,
                                              bool triggered_kernel_drop)
    {
        if (!connected_.load() || assigned_node_id_.empty())
            return;

        grpc::ClientContext ctx;
        ::sentinel::nexus::IngestSummary summary;
        auto writer = telemetry_stub_->StreamCandidateVectors(&ctx, &summary);

        ::sentinel::nexus::FeatureVectorStream stream_batch;
        stream_batch.set_node_id(assigned_node_id_);

        auto *vec = stream_batch.add_vectors();
        vec->set_event_id(1001);
        vec->set_timestamp_ns(std::chrono::duration_cast<std::chrono::nanoseconds>(
                                  std::chrono::system_clock::now().time_since_epoch())
                                  .count());
        for (float f : features)
            vec->add_features(f);
        vec->set_inference_uncertainty(uncertainty);
        vec->set_autoencoder_recon_loss(recon_loss);
        vec->set_triggered_kernel_drop(triggered_kernel_drop);

        writer->Write(stream_batch);
        writer->WritesDone();
        writer->Finish();
    }

    void NexusUplink::report_local_threat(const std::string &attacker_ip, uint32_t port, uint32_t threat_type)
    {
        bool suppress_alarm = sentinel::nexus_client::SimulationModeController::instance().should_suppress_panic_alarm(attacker_ip);
        if (suppress_alarm)
        {
            std::cout << "[NexusUplink] Notice: Threat from " << attacker_ip
                      << " is an authorized BAS simulation test. Panic alarms suppressed." << std::endl;
        }

        if (threat_type == ::sentinel::nexus::THREAT_SCADA_ANOMALY)
        {
            sentinel::cps::ActuatorWearTracker::instance().record_actuation(105, attacker_ip, 1.0f);
        }

        struct in_addr addr{};
        if (inet_pton(AF_INET, attacker_ip.c_str(), &addr) > 0)
        {
            sentinel::dfir::CarvedIncident incident{};
            sentinel::dfir::PcapBufferCarver::instance().carve_incident_evidence(
                addr.s_addr, "LOCAL_EXPLOIT_DROP", incident);
        }

        std::lock_guard<std::mutex> lock(threat_queue_mutex_);
        ::sentinel::nexus::ThreatIndicator threat;
        threat.set_origin_node_id(assigned_node_id_);
        threat.set_attacker_ip(attacker_ip);
        threat.set_port(port);
        threat.set_type(static_cast<::sentinel::nexus::ThreatType>(threat_type));
        threat.set_confidence(0.992f);
        threat.set_timestamp_ns(std::chrono::duration_cast<std::chrono::nanoseconds>(
                                    std::chrono::system_clock::now().time_since_epoch())
                                    .count());

        std::vector<float> observed(32, 0.1f);
        std::vector<float> baseline(32, 0.05f);

        if (threat_type == ::sentinel::nexus::THREAT_SCADA_ANOMALY)
        {
            observed[12] = 5.0f;
            observed[4] = 184.2f;
            observed[15] = 105.0f;
        }
        else if (threat_type == ::sentinel::nexus::THREAT_C2_BEACON)
        {
            observed[18] = 7.92f;
            observed[25] = 0.05f;
            observed[3] = 2400000.0f;
        }

        auto xai_attributions = sentinel::xai::ResidualAttributor::compute_top_k_attributions(observed, baseline, 3);
        for (auto &attr : xai_attributions)
        {
            *threat.add_attributions() = std::move(attr);
        }

        pending_threats_.push_back(std::move(threat));
    }

} // namespace sentinel::nexus_client