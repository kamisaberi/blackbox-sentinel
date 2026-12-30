// File: /home/kami/blackbox-sentinel/examples/12_test_udp_ingress_and_model_router.cpp
#include "sentinel/ingress/IngressManager.hpp"
#include "ai/ModelRouter.hpp"

#include <arpa/inet.h>
#include <cmath>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#include <vector>

#define CHECK(cond)                                                                                \
    do {                                                                                           \
        if (!(cond)) {                                                                             \
            std::cerr << "[FAIL] Check failed at line " << __LINE__ << ": " << #cond << "\n";     \
            return 1;                                                                              \
        }                                                                                          \
    } while (0)

int main()
{
    // 1. Verify backward-compatible default (port=0, allow_ephemeral=false, env unset -> inactive)
    {
        sentinel::ingress::IngressManager mgr;
        if (!std::getenv("SENTINEL_UDP_PORT")) {
            CHECK(!mgr.start_udp());
            CHECK(!mgr.is_live_capture_active());
        }
    }

    // 2. Verify live Bus E UDP ingestion over loopback without CAP_NET_RAW
    {
        sentinel::ingress::IngressManager mgr;
        CHECK(mgr.start_udp(0, "127.0.0.1", true));
        const uint16_t bound_port = mgr.active_udp_port();
        CHECK(bound_port > 0);
        CHECK(mgr.is_live_capture_active());

        int tx = socket(AF_INET, SOCK_DGRAM, 0);
        CHECK(tx >= 0);

        sockaddr_in dst{};
        dst.sin_family = AF_INET;
        dst.sin_port = htons(bound_port);
        CHECK(inet_pton(AF_INET, "127.0.0.1", &dst.sin_addr) == 1);

        uint8_t payload[32]{};
        payload[0] = 0x10;
        payload[1] = 0x01;
        payload[19] = 12;

        const ssize_t sent = sendto(tx, payload, sizeof(payload), 0,
                                    reinterpret_cast<const sockaddr*>(&dst), sizeof(dst));
        CHECK(sent == static_cast<ssize_t>(sizeof(payload)));
        close(tx);

        bool got_frame = false;
        bool callback_ok = true;
        const size_t polled = mgr.poll_frames(
            [&](const SentinelRawPacket& pkt, const sentinel::ingress::CapturedFrameMeta& meta) {
                if (pkt.length != sizeof(payload) ||
                    pkt.transport_proto != 17 ||
                    meta.transport_proto != 17 ||
                    meta.dst_port != bound_port ||
                    meta.bus != sentinel::ingress::IngressBusType::UDP_SOCKET ||
                    meta.src_ip_str != "127.0.0.1" ||
                    pkt.data[0] != 0x10 || pkt.data[1] != 0x01) {
                    callback_ok = false;
                    return;
                }
                got_frame = true;
            },
            100,
            8);
        CHECK(polled == 1 && got_frame && callback_ok);
        mgr.stop();
        CHECK(!mgr.is_live_capture_active());
    }

    // 3. Verify ModelRouter calibrated scoring (RMSE / scalar prob & sigmoid / 2-class softmax / entropy)
    {
        const float in_vec[4]  = {0.2f, 0.4f, 0.6f, 0.8f};
        const float out_vec[4] = {0.2f, 0.4f, 0.6f, 0.8f};
        CHECK(std::abs(sentinel::ai::ModelRouter::score_output_tensor(in_vec, 4, out_vec, 4, 0.0f)) < 1e-6f);

        // Case 2a: In-range [0, 1] scalar stays direct probability
        const float scalar_zero[1] = {0.0f};
        const float scalar_mid[1]  = {0.73f};
        CHECK(std::abs(sentinel::ai::ModelRouter::score_output_tensor(in_vec, 4, scalar_zero, 1, 0.0f) - 0.0f) < 1e-6f);
        CHECK(std::abs(sentinel::ai::ModelRouter::score_output_tensor(in_vec, 4, scalar_mid, 1, 0.0f) - 0.73f) < 1e-6f);

        // Case 2b: Out-of-range scalar applies sigmoid(v)
        const float scalar_pos[1] = {2.0f};
        const float scalar_neg[1] = {-2.0f};
        const float exp_pos = 1.0f / (1.0f + std::exp(-2.0f));
        const float exp_neg = 1.0f / (1.0f + std::exp(2.0f));
        CHECK(std::abs(sentinel::ai::ModelRouter::score_output_tensor(in_vec, 4, scalar_pos, 1, 0.0f) - exp_pos) < 1e-5f);
        CHECK(std::abs(sentinel::ai::ModelRouter::score_output_tensor(in_vec, 4, scalar_neg, 1, 0.0f) - exp_neg) < 1e-5f);

        // Case 3a: 2-class softmax (handles negative logits cleanly)
        const float equal_neg[2] = {-8.0f, -8.0f};
        const float p_eq = sentinel::ai::ModelRouter::score_output_tensor(in_vec, 4, equal_neg, 2, 0.0f);
        CHECK(std::abs(p_eq - 0.5f) < 1e-5f);

        const float benign_logits[2] = {5.0f, -5.0f};
        const float p_benign = sentinel::ai::ModelRouter::score_output_tensor(in_vec, 4, benign_logits, 2, 0.0f);
        CHECK(p_benign < 1e-4f);

        const float attack_logits[2] = {-5.0f, 5.0f};
        const float p_attack = sentinel::ai::ModelRouter::score_output_tensor(in_vec, 4, attack_logits, 2, 0.0f);
        CHECK(p_attack > 0.9999f);

        // Case 3b: Uniform 4-class normalized Shannon entropy -> ~1.0
        const float uniform4[4] = {1.0f, 1.0f, 1.0f, 1.0f};
        const float ent = sentinel::ai::ModelRouter::score_output_tensor(in_vec, 2, uniform4, 4, 0.0f);
        CHECK(std::abs(ent - 1.0f) < 1e-5f);
    }

    std::cout << "[PASS] TestUdpIngressAndModelRouter: Bus E UDP loopback + calibrated ModelRouter scoring verified." << std::endl;
    return 0;
}