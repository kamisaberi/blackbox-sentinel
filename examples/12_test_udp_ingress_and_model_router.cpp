// File: /home/kami/blackbox-sentinel/examples/12_test_udp_ingress_and_model_router.cpp
#include "sentinel/ingress/IngressManager.hpp"
#include "ai/ModelRouter.hpp"

#include <arpa/inet.h>
#include <cassert>
#include <cmath>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#include <vector>

int main()
{
    // 1. Verify backward-compatible default (port=0, allow_ephemeral=false, env unset -> inactive)
    {
        sentinel::ingress::IngressManager mgr;
        if (!std::getenv("SENTINEL_UDP_PORT")) {
            assert(!mgr.start_udp());
            assert(!mgr.is_live_capture_active());
        }
    }

    // 2. Verify live Bus E UDP ingestion over loopback without CAP_NET_RAW
    {
        sentinel::ingress::IngressManager mgr;
        assert(mgr.start_udp(0, "127.0.0.1", true));
        const uint16_t bound_port = mgr.active_udp_port();
        assert(bound_port > 0);
        assert(mgr.is_live_capture_active());

        int tx = socket(AF_INET, SOCK_DGRAM, 0);
        assert(tx >= 0);

        sockaddr_in dst{};
        dst.sin_family = AF_INET;
        dst.sin_port = htons(bound_port);
        assert(inet_pton(AF_INET, "127.0.0.1", &dst.sin_addr) == 1);

        // 32-byte STANAG-like payload
        uint8_t payload[32]{};
        payload[0] = 0x10;
        payload[1] = 0x01;
        payload[19] = 12;

        ssize_t sent = sendto(tx, payload, sizeof(payload), 0,
                              reinterpret_cast<const sockaddr*>(&dst), sizeof(dst));
        assert(sent == static_cast<ssize_t>(sizeof(payload)));
        close(tx);

        bool got_frame = false;
        size_t polled = mgr.poll_frames(
            [&](const SentinelRawPacket& pkt, const sentinel::ingress::CapturedFrameMeta& meta) {
                assert(pkt.length == sizeof(payload));
                assert(pkt.transport_proto == 17);
                assert(meta.transport_proto == 17);
                assert(meta.dst_port == bound_port);
                assert(meta.bus == sentinel::ingress::IngressBusType::UDP_SOCKET);
                assert(meta.src_ip_str == "127.0.0.1");
                assert(pkt.data[0] == 0x10 && pkt.data[1] == 0x01);
                got_frame = true;
            },
            100,
            8);
        assert(polled == 1 && got_frame);
        mgr.stop();
        assert(!mgr.is_live_capture_active());
    }

    // 3. Verify ModelRouter calibrated scoring (RMSE / sigmoid / 2-class softmax / entropy)
    {
        const float in_vec[4]  = {0.2f, 0.4f, 0.6f, 0.8f};
        const float out_vec[4] = {0.2f, 0.4f, 0.6f, 0.8f};
        assert(std::abs(sentinel::ai::ModelRouter::score_output_tensor(in_vec, 4, out_vec, 4, 0.0f)) < 1e-6f);

        const float scalar_zero[1] = {0.0f};
        assert(std::abs(sentinel::ai::ModelRouter::score_output_tensor(in_vec, 4, scalar_zero, 1, 0.0f) - 0.5f) < 1e-5f);

        const float equal_neg[2] = {-8.0f, -8.0f};
        const float p_eq = sentinel::ai::ModelRouter::score_output_tensor(in_vec, 4, equal_neg, 2, 0.0f);
        assert(std::abs(p_eq - 0.5f) < 1e-5f);

        const float benign_logits[2] = {5.0f, -5.0f};
        const float p_benign = sentinel::ai::ModelRouter::score_output_tensor(in_vec, 4, benign_logits, 2, 0.0f);
        assert(p_benign < 1e-4f);

        const float attack_logits[2] = {-5.0f, 5.0f};
        const float p_attack = sentinel::ai::ModelRouter::score_output_tensor(in_vec, 4, attack_logits, 2, 0.0f);
        assert(p_attack > 0.9999f);

        const float uniform4[4] = {1.0f, 1.0f, 1.0f, 1.0f};
        const float ent = sentinel::ai::ModelRouter::score_output_tensor(in_vec, 2, uniform4, 4, 0.0f);
        assert(std::abs(ent - 1.0f) < 1e-5f);
    }

    std::cout << "[PASS] TestUdpIngressAndModelRouter: Bus E UDP loopback + calibrated ModelRouter scoring verified." << std::endl;
    return 0;
}