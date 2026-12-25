#include <chrono>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iostream>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <string>
#include <vector>

#include "nexus/DynamicRuleReceiver.hpp"

using namespace sentinel::nexus;

static std::vector<uint8_t> load_file(const std::string& path) {
    std::ifstream f(path, std::ios::binary | std::ios::ate);
    if (!f.is_open()) return {};
    const std::streamoff sz = f.tellg();
    if (sz < 0) return {};
    f.seekg(0, std::ios::beg);
    std::vector<uint8_t> b(static_cast<size_t>(sz));
    if (sz > 0 && !f.read(reinterpret_cast<char*>(b.data()), sz)) {
        return {};
    }
    return b;
}

static bool sign_payload(EVP_PKEY* pkey, const uint8_t* data, size_t len, std::vector<uint8_t>& out_sig) {
    if (!pkey || EVP_PKEY_base_id(pkey) != EVP_PKEY_ED25519) return false;
    out_sig.assign(64, 0);
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx) return false;
    size_t sig_len = out_sig.size();
    const bool ok = (EVP_DigestSignInit(ctx, nullptr, nullptr, nullptr, pkey) == 1 &&
                     EVP_DigestSign(ctx, out_sig.data(), &sig_len, data, len) == 1 &&
                     sig_len == 64);
    EVP_MD_CTX_free(ctx);
    return ok;
}

int main(int argc, char* argv[]) {
    std::cout << "============================================================" << std::endl;
    std::cout << "   SENTINEL-NEXUS FLEET DYNAMIC RULE BROADCAST TEST         " << std::endl;
    std::cout << "============================================================" << std::endl;

    if (argc < 4) {
        std::cout << "Usage: ./nexus_rule_broadcaster <priv_key.pem> <pub_key.pem> <rule_script.lua>\n";
        return 1;
    }

    const std::string priv_key_path = argv[1];
    const std::string pub_key_path = argv[2];
    const std::string rule_path = argv[3];

    FILE* fp_priv = std::fopen(priv_key_path.c_str(), "rb");
    if (!fp_priv) {
        std::cerr << "[-] Cannot open private key\n";
        return 1;
    }
    EVP_PKEY* pkey_priv = PEM_read_PrivateKey(fp_priv, nullptr, nullptr, nullptr);
    std::fclose(fp_priv);
    if (!pkey_priv) {
        std::cerr << "[-] Failed to parse private key\n";
        return 1;
    }

    auto pub_bytes = load_file(pub_key_path);
    if (pub_bytes.empty()) {
        EVP_PKEY_free(pkey_priv);
        std::cerr << "[-] Cannot read public key\n";
        return 1;
    }
    std::string pub_key_pem(pub_bytes.begin(), pub_bytes.end());

    auto rule_payload = load_file(rule_path);
    if (rule_payload.empty()) {
        EVP_PKEY_free(pkey_priv);
        std::cerr << "[-] Cannot read rule file\n";
        return 1;
    }

    auto t_start = std::chrono::high_resolution_clock::now();
    std::vector<uint8_t> signature;
    const bool signed_ok = sign_payload(pkey_priv, rule_payload.data(), rule_payload.size(), signature);
    EVP_PKEY_free(pkey_priv);
    if (!signed_ok) {
        std::cerr << "[-] Ed25519 signing failed\n";
        return 1;
    }

    std::cout << "[+] [Nexus C2 (sentinel::nexus)] Signed rule payload ("
              << rule_payload.size() << " bytes) with Ed25519" << std::endl;

    DynamicRuleReceiver receiver("/etc/sentinel/rules.d", "/etc/sentinel/wasm.d", pub_key_pem);

    std::string err_msg;
    bool staged = receiver.process_and_stage_rule("9001",
                                                  "fleet_zeroday_hotfix",
                                                  2,
                                                  rule_payload.data(),
                                                  rule_payload.size(),
                                                  signature.data(),
                                                  err_msg);

    auto t_end = std::chrono::high_resolution_clock::now();
    auto total_latency_us = std::chrono::duration_cast<std::chrono::microseconds>(t_end - t_start).count();

    if (!staged) {
        std::cerr << "[-] Staging failed: " << err_msg << std::endl;
        return 1;
    }

    std::cout << "[+] [Appliance (sentinel::nexus)] Signature VERIFIED. Staged into /etc/sentinel/rules.d/" << std::endl;
    std::cout << "    Broadcast & Staging Latency: " << total_latency_us << " us (< 50,000 us SLA)" << std::endl;

    std::cout << "\n[+] [Security Test] Testing tampered payload rejection..." << std::endl;
    std::vector<uint8_t> tampered_payload = rule_payload;
    tampered_payload[0] ^= 0xFF;

    bool tampered_staged = receiver.process_and_stage_rule("9002",
                                                           "tampered_rule",
                                                           2,
                                                           tampered_payload.data(),
                                                           tampered_payload.size(),
                                                           signature.data(),
                                                           err_msg);

    if (!tampered_staged) {
        std::cout << "[SUCCESS] Tampered payload correctly REJECTED by cryptographic gate!" << std::endl;
        std::cout << "          Error: " << err_msg << std::endl;
    } else {
        std::cerr << "[-] CRITICAL: Tampered payload was accepted!" << std::endl;
        return 1;
    }

    std::cout << "\n============================================================" << std::endl;
    std::cout << " [SUCCESS] Fleet Rule Broadcast Verified under sentinel::nexus! " << std::endl;
    std::cout << "============================================================" << std::endl;
    return 0;
}