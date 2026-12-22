#include "evidence_signer.hpp"
#include <fstream>
#include <iomanip>
#include <openssl/evp.h>
#include <sstream>

namespace sentinel::modules::dfir {

std::string EvidenceSigner::compute_sha256_file(const std::string& filepath) {
    std::ifstream file(filepath, std::ios::binary);
    if (!file.is_open()) return "";

    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx) return "";

    bool ok = (EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) == 1);
    char buf[4096];
    while (ok && file.read(buf, sizeof(buf))) {
        ok = (EVP_DigestUpdate(ctx, buf, static_cast<size_t>(file.gcount())) == 1);
    }
    if (ok && file.gcount() > 0) {
        ok = (EVP_DigestUpdate(ctx, buf, static_cast<size_t>(file.gcount())) == 1);
    }

    unsigned char hash[EVP_MAX_MD_SIZE]{};
    unsigned int hash_len = 0;
    if (ok) {
        ok = (EVP_DigestFinal_ex(ctx, hash, &hash_len) == 1);
    }
    EVP_MD_CTX_free(ctx);

    if (!ok) return "";
    std::ostringstream ss;
    for (unsigned int i = 0; i < hash_len; ++i) {
        ss << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(hash[i]);
    }
    return ss.str();
}

bool EvidenceSigner::seal_evidence(const std::string& filepath, const std::string& case_id, std::string& out_receipt) {
    std::string hash = compute_sha256_file(filepath);
    if (hash.empty()) return false;

    out_receipt = "CASE_ID:" + case_id + "|HASH_SHA256:" + hash + "|STATUS:CHAIN_OF_CUSTODY_SEALED";
    return true;
}

} // namespace sentinel::modules::dfir