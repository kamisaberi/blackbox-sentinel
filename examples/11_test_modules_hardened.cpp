#include <cmath>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <limits>
#include <string>
#include <vector>

#include "modules/11_rasp/sql_interceptor.hpp"
#include "modules/13_ddos/syn_flood_guard.hpp"
#include "modules/13_ddos/udp_rate_limiter.hpp"
#include "modules/16_cdr/docx_sanitizer.hpp"
#include "modules/16_cdr/pdf_sanitizer.hpp"
#include "modules/18_cps_sec/modbus_parser.hpp"
#include "modules/18_cps_sec/physics_validator.hpp"
#include "modules/20_fse/backdoor_scanner.hpp"
#include "modules/24_ztna/dynamic_trust_calc.hpp"
#include "modules/26_ddp/decoy_plc_trap.hpp"
#include "modules/26_ddp/decoy_ssh_trap.hpp"
#include "modules/26_ddp/honey_token_monitor.hpp"

namespace {

int g_failures = 0;

void require_cond(bool cond, const char *label)
{
    if (!cond)
    {
        std::cerr << "[FAIL] " << label << std::endl;
        ++g_failures;
    }
    else
    {
        std::cout << "[PASS] " << label << std::endl;
    }
}

void append_le16(std::vector<uint8_t> &out, uint16_t v)
{
    out.push_back(static_cast<uint8_t>(v & 0xFF));
    out.push_back(static_cast<uint8_t>((v >> 8) & 0xFF));
}

void append_le32(std::vector<uint8_t> &out, uint32_t v)
{
    out.push_back(static_cast<uint8_t>(v & 0xFF));
    out.push_back(static_cast<uint8_t>((v >> 8) & 0xFF));
    out.push_back(static_cast<uint8_t>((v >> 16) & 0xFF));
    out.push_back(static_cast<uint8_t>((v >> 24) & 0xFF));
}

std::vector<uint8_t> make_zip_entry(const std::string &name, uint32_t comp_size, uint32_t uncomp_size)
{
    std::vector<uint8_t> buf;
    append_le32(buf, 0x04034b50U); // Local file header signature
    append_le16(buf, 20);          // Version needed
    append_le16(buf, 0);           // Flags
    append_le16(buf, 8);           // Deflate
    append_le16(buf, 0);           // Mod time
    append_le16(buf, 0);           // Mod date
    append_le32(buf, 0x12345678U); // CRC32
    append_le32(buf, comp_size);
    append_le32(buf, uncomp_size);
    append_le16(buf, static_cast<uint16_t>(name.size()));
    append_le16(buf, 0); // Extra len
    buf.insert(buf.end(), name.begin(), name.end());
    buf.resize(buf.size() + comp_size, 0x41);
    return buf;
}

} // namespace

int main()
{
    // 1. ModbusParser (18_cps_sec)
    {
        sentinel::modules::cps_sec::ModbusParser parser;
        const uint8_t valid_fc05[12] = {0x00, 0x07, 0x00, 0x00, 0x00, 0x06, 0x01, 0x05, 0x00, 0x10, 0xFF, 0x00};
        auto f_ok = parser.parse_mbap(valid_fc05, sizeof(valid_fc05));
        require_cond(f_ok.valid && f_ok.transaction_id == 7 && f_ok.function_code == 0x05 &&
                         f_ok.reference_address == 0x0010 && parser.is_write_function(f_ok.function_code),
                     "ModbusParser valid FC=0x05");

        const uint8_t truncated[12] = {0x00, 0x07, 0x00, 0x00, 0x00, 0x20, 0x01, 0x05, 0x00, 0x10, 0xFF, 0x00};
        auto f_trunc = parser.parse_mbap(truncated, sizeof(truncated));
        require_cond(!f_trunc.valid, "ModbusParser rejects truncated MBAP length");

        const uint8_t bad_proto[8] = {0x00, 0x01, 0x00, 0x02, 0x00, 0x02, 0x01, 0x03};
        require_cond(!parser.parse_mbap(bad_proto, sizeof(bad_proto)).valid,
                     "ModbusParser rejects non-zero protocol ID");
    }

    // 2. PhysicsValidator (18_cps_sec)
    {
        sentinel::modules::cps_sec::PhysicsValidator pv;
        std::string viol;
        const double qnan = std::numeric_limits<double>::quiet_NaN();
        const double pinf = std::numeric_limits<double>::infinity();

        require_cond(pv.validate_chemical_tank_pressure(45.0, viol), "PhysicsValidator allows 45 PSI");
        require_cond(!pv.validate_chemical_tank_pressure(qnan, viol), "PhysicsValidator rejects NaN pressure");
        require_cond(!pv.validate_chemical_tank_pressure(pinf, viol), "PhysicsValidator rejects Inf pressure");
        require_cond(!pv.validate_chemical_tank_pressure(-10.0, viol), "PhysicsValidator rejects negative pressure");
        require_cond(!pv.validate_chemical_tank_pressure(2.0, viol), "PhysicsValidator rejects vacuum <5 PSI");
        require_cond(!pv.validate_chemical_tank_pressure(95.0, viol), "PhysicsValidator rejects overpressure >90 PSI");

        require_cond(pv.validate_turbine_rpm(1800.0, 2000.0, viol), "PhysicsValidator allows 1800->2000 RPM");
        require_cond(!pv.validate_turbine_rpm(1800.0, qnan, viol), "PhysicsValidator rejects NaN RPM");
        require_cond(!pv.validate_turbine_rpm(-5.0, 100.0, viol), "PhysicsValidator rejects negative RPM");
        require_cond(!pv.validate_turbine_rpm(3000.0, 3800.0, viol), "PhysicsValidator rejects overspeed RPM");
        require_cond(!pv.validate_turbine_rpm(100.0, 1800.0, viol), "PhysicsValidator rejects torque jump");
    }

    // 3. DynamicTrustCalculator (24_ztna)
    {
        sentinel::modules::ztna::DynamicTrustCalculator tc;
        require_cond(tc.get_score("new-node") == 100, "DynamicTrust baseline 100");
        require_cond(tc.evaluate_trust("", 0.1f) == 0, "DynamicTrust rejects empty device_id");
        require_cond(tc.evaluate_trust("plc-01", 0.90f) == 60, "DynamicTrust decays on high risk");
        require_cond(tc.evaluate_trust("plc-01", std::numeric_limits<float>::quiet_NaN()) == 0,
                     "DynamicTrust fails closed to 0 on NaN risk");
        require_cond(tc.evaluate_trust("plc-01", 0.10f) == 1, "DynamicTrust slowly recovers on clean input");
    }

    // 4. DDP Traps (26_ddp)
    {
        sentinel::modules::ddp::DecoyPLCTrap plc;
        std::string alert;
        require_cond(plc.handle_probe(502, "", alert), "DecoyPLCTrap catches port 502");
        require_cond(plc.handle_probe(80, "COTP_CONNECT", alert), "DecoyPLCTrap catches COTP");
        require_cond(!plc.handle_probe(443, "GET /index.html", alert), "DecoyPLCTrap ignores benign HTTPS");

        sentinel::modules::ddp::DecoySSHTrap ssh;
        require_cond(ssh.record_connection("10.240.0.99", 2222), "DecoySSHTrap traps port 2222");
        require_cond(!ssh.record_connection("10.240.0.99", 80), "DecoySSHTrap ignores port 80");
        for (int i = 0; i < 4150; ++i)
        {
            (void)ssh.record_connection("10.1." + std::to_string(i / 250) + "." + std::to_string(i % 250), 2222);
        }
        require_cond(ssh.trapped_attacker_count() == 4096, "DecoySSHTrap enforces 4096-IP cap");

        sentinel::modules::ddp::HoneyTokenMonitor htm;
        require_cond(!htm.check_token_access("", alert), "HoneyTokenMonitor ignores empty payload");
        require_cond(htm.check_token_access("leaked AKIA_CANARY_HONEY_KEY in log", alert),
                     "HoneyTokenMonitor catches canary AWS key");
    }

    // 5. DDoS Guards (13_ddos)
    {
        sentinel::modules::ddos::SYNFloodGuard syn(5);
        double rate = 0.0;
        require_cond(!syn.evaluate_syn_packet("", rate), "SYNFloodGuard ignores empty IP");
        for (int i = 0; i < 5; ++i)
        {
            require_cond(!syn.evaluate_syn_packet("192.0.2.10", rate), "SYNFloodGuard allows within threshold");
        }
        require_cond(syn.evaluate_syn_packet("192.0.2.10", rate) && rate > 0.0,
                     "SYNFloodGuard triggers flood above threshold");

        sentinel::modules::ddos::UDPRateLimiter udp(1000, 100.0);
        require_cond(udp.check_packet("198.51.100.5", 500), "UDPRateLimiter allows first 500B");
        require_cond(udp.check_packet("198.51.100.5", 450), "UDPRateLimiter allows second 450B");
        require_cond(!udp.check_packet("198.51.100.5", 200), "UDPRateLimiter drops over-budget 200B");
        require_cond(!udp.check_packet("198.51.100.5", 1500), "UDPRateLimiter rejects >capacity packet");
        require_cond(!udp.check_packet("", 100), "UDPRateLimiter rejects empty IP");

        sentinel::modules::ddos::UDPRateLimiter udp_nan(1000, std::numeric_limits<double>::quiet_NaN());
        require_cond(udp_nan.check_packet("198.51.100.9", 1000), "UDPRateLimiter clamps NaN refill safely");
        require_cond(!udp_nan.check_packet("198.51.100.9", 1), "UDPRateLimiter does not refill with NaN rate");
    }

    // 6. PDF & DOCX Sanitizers (16_cdr)
    {
        sentinel::modules::cdr::PDFSanitizer pdf;
        const std::string benign_pdf = "%PDF-1.7\n1 0 obj << /Type /JSON /Name /JSession >> endobj\n%%EOF";
        auto r_ok = pdf.sanitize_pdf_stream(reinterpret_cast<const uint8_t *>(benign_pdf.data()), benign_pdf.size());
        require_cond(!r_ok.malicious_elements_found && r_ok.stripped_objects_count == 0,
                     "PDFSanitizer avoids false positive on /JSON");

        const std::string evil_pdf = "%PDF-1.7\n1 0 obj << /OpenAction 2 0 R /J#61vaScript (app.launchURL('x')) /J#53 (y) >>";
        auto r_bad = pdf.sanitize_pdf_stream(reinterpret_cast<const uint8_t *>(evil_pdf.data()), evil_pdf.size());
        const std::string cleaned(r_bad.clean_buffer.begin(), r_bad.clean_buffer.end());
        require_cond(r_bad.malicious_elements_found && r_bad.stripped_objects_count >= 3 &&
                         cleaned.find("#61") == std::string::npos && cleaned.find("/OpenAction") == std::string::npos,
                     "PDFSanitizer neutralizes #XX hex-obfuscated JS and OpenAction");

        const std::string non_pdf = "MZ_NOT_A_PDF_POLYGLOT";
        require_cond(pdf.sanitize_pdf_stream(reinterpret_cast<const uint8_t *>(non_pdf.data()), non_pdf.size()).malicious_elements_found,
                     "PDFSanitizer flags missing %PDF- magic");

        sentinel::modules::cdr::DOCXSanitizer docx;
        std::string finding;
        auto clean_zip = make_zip_entry("word/document.xml", 12, 24);
        require_cond(!docx.detect_vba_macros(clean_zip.data(), clean_zip.size(), finding),
                     "DOCXSanitizer allows clean ZIP entry");

        auto macro_zip = make_zip_entry("WORD/VBAProject.BIN", 16, 32);
        require_cond(docx.detect_vba_macros(macro_zip.data(), macro_zip.size(), finding),
                     "DOCXSanitizer detects case-varied vbaProject.bin inside ZIP header");

        auto bomb_zip = make_zip_entry("word/media/img.bin", 100, 200000);
        require_cond(docx.detect_vba_macros(bomb_zip.data(), bomb_zip.size(), finding),
                     "DOCXSanitizer flags >100x OOXML zip-bomb ratio");

        require_cond(docx.detect_dde_exploit("<w:instrText> D&#68;EAUTO   cmd.exe /c whoami </w:instrText>", finding),
                     "DOCXSanitizer catches XML-entity-obfuscated DDEAUTO");
        require_cond(!docx.detect_dde_exploit("<w:t>Annual Substation Safety Report</w:t>", finding),
                     "DOCXSanitizer allows benign XML");
    }

    // 7. SQLInterceptor (11_rasp)
    {
        sentinel::modules::rasp::SQLInterceptor sql;
        std::string viol;
        require_cond(sql.is_query_parameterized("SELECT id, name FROM nodes WHERE id = ?", viol),
                     "SQLInterceptor allows ? parameterized query");
        require_cond(sql.is_query_parameterized("SELECT * FROM users WHERE tenant = $1", viol),
                     "SQLInterceptor allows $1 parameterized query");
        require_cond(!sql.is_query_parameterized("SELECT * FROM users WHERE id = 1 OR 1=1", viol),
                     "SQLInterceptor blocks lowercase/inline OR 1=1");
        require_cond(!sql.is_query_parameterized("SELECT * FROM users WHERE id = '1' /*!UNION SELECT 1,2*/", viol),
                     "SQLInterceptor blocks /*!...*/ conditional SQL comment");
        require_cond(!sql.is_query_parameterized("SELECT * FROM users; DROP TABLE nodes;", viol),
                     "SQLInterceptor blocks stacked DROP TABLE");
        require_cond(!sql.is_query_parameterized("SELECT SLEEP(5)", viol),
                     "SQLInterceptor blocks blind SLEEP()");
        require_cond(!sql.is_query_parameterized("SELECT * FROM users WHERE id = 'unclosed", viol),
                     "SQLInterceptor blocks unclosed quote injection");
    }

    // 8. BackdoorScanner (20_fse)
    {
        sentinel::modules::fse::BackdoorScanner bs;
        std::string finding;

        std::vector<uint8_t> benign(256, 0x00);
        const std::string ok_str = "UEFI_FIRMWARE_SIGNED_VOLUME_OK";
        std::memcpy(benign.data(), ok_str.data(), ok_str.size());
        require_cond(!bs.scan_for_rootkit_signatures(benign.data(), benign.size(), finding),
                     "BackdoorScanner allows benign firmware image");

        // UTF-16LE "BlackLotus"
        std::vector<uint8_t> u16_buf(128, 0x00);
        const char *pat = "BlackLotus";
        for (size_t i = 0; i < 10; ++i)
        {
            u16_buf[20 + i * 2] = static_cast<uint8_t>(pat[i]);
            u16_buf[20 + i * 2 + 1] = 0x00;
        }
        require_cond(bs.scan_for_rootkit_signatures(u16_buf.data(), u16_buf.size(), finding),
                     "BackdoorScanner detects UTF-16LE BlackLotus signature");

        // Malicious PE section ".smmhook"
        std::vector<uint8_t> pe(512, 0x00);
        pe[0] = 'M';
        pe[1] = 'Z';
        pe[60] = 0x80; // e_lfanew = 0x80
        pe[0x80] = 'P';
        pe[0x81] = 'E';
        pe[0x80 + 6] = 1;  // NumberOfSections = 1
        pe[0x80 + 20] = 0; // SizeOfOptionalHeader = 0
        const char *sec = ".smmhook";
        std::memcpy(pe.data() + 0x80 + 24, sec, 8);
        require_cond(bs.scan_for_rootkit_signatures(pe.data(), pe.size(), finding),
                     "BackdoorScanner detects rogue PE .smmhook section");

        // High-entropy 8192-byte packed payload (xorshift32)
        std::vector<uint8_t> high_ent(8192);
        uint32_t rng = 0x9E3779B9U;
        for (size_t i = 0; i < high_ent.size(); ++i)
        {
            rng ^= rng << 13;
            rng ^= rng >> 17;
            rng ^= rng << 5;
            high_ent[i] = static_cast<uint8_t>(rng & 0xFF);
        }
        require_cond(bs.scan_for_rootkit_signatures(high_ent.data(), high_ent.size(), finding),
                     "BackdoorScanner detects >=7.85 bits/byte high-entropy packed blob");
    }

    if (g_failures != 0)
    {
        std::cerr << "[-] TestModulesHardened FAILED checks: " << g_failures << std::endl;
        return 1;
    }
    std::cout << "[+] TestModulesHardened: ALL Wave D1/D2 module assertions PASSED." << std::endl;
    return 0;
}