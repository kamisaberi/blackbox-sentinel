cmake_minimum_required(VERSION 3.20)
project(blackbox-sentinel VERSION 1.0.0 LANGUAGES CXX C)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)

add_compile_options(-O3 -Wall -Wextra -pthread -march=native)

set(CMAKE_SKIP_BUILD_RPATH FALSE)
set(CMAKE_BUILD_WITH_INSTALL_RPATH FALSE)
set(CMAKE_INSTALL_RPATH "/usr/local/lib")
set(CMAKE_INSTALL_RPATH_USE_LINK_PATH TRUE)

include_directories(
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    /usr/local/include
)

find_package(Threads REQUIRED)
find_library(SQLITE3_LIB sqlite3 REQUIRED)
find_package(OpenSSL REQUIRED)
find_library(BPF_LIB bpf REQUIRED)
find_library(ELF_LIB elf REQUIRED)

find_package(Protobuf REQUIRED)
find_package(gRPC CONFIG REQUIRED)

find_package(PkgConfig REQUIRED)
pkg_check_modules(LUAJIT REQUIRED luajit)

find_library(BLACKBOX_LIB blackbox REQUIRED PATHS /usr/local/lib /usr/lib)
find_library(XINFER_LIB xinfer REQUIRED PATHS /usr/local/lib /usr/lib)
find_library(SENTINELFS_LIB sentinelfs REQUIRED PATHS /usr/local/lib /usr/lib)
find_package(SentinelCenturyPillars QUIET PATHS /usr/local/lib/cmake/SentinelCenturyPillars)
message(STATUS "[blackbox-sentinel] Century Pillars SDK Found: ${SentinelCenturyPillars_FOUND}")

set(PROTO_DIR "${CMAKE_CURRENT_SOURCE_DIR}/proto")
set(PROTO_SRCS
    ${PROTO_DIR}/common.proto
    ${PROTO_DIR}/fleet.proto
    ${PROTO_DIR}/telemetry.proto
    ${PROTO_DIR}/intelligence.proto
    ${PROTO_DIR}/model_ota.proto
)

set(GENERATED_PROTO_DIR "${CMAKE_CURRENT_BINARY_DIR}/generated")
file(MAKE_DIRECTORY ${GENERATED_PROTO_DIR})

set(PROTO_GEN_HDRS)
set(PROTO_GEN_SRCS)
set(GRPC_GEN_HDRS)
set(GRPC_GEN_SRCS)

foreach(proto_file ${PROTO_SRCS})
    get_filename_component(proto_name ${proto_file} NAME_WLE)
    set(proto_hdr "${GENERATED_PROTO_DIR}/${proto_name}.pb.h")
    set(proto_src "${GENERATED_PROTO_DIR}/${proto_name}.pb.cc")
    set(grpc_hdr "${GENERATED_PROTO_DIR}/${proto_name}.grpc.pb.h")
    set(grpc_src "${GENERATED_PROTO_DIR}/${proto_name}.grpc.pb.cc")

    list(APPEND PROTO_GEN_HDRS ${proto_hdr})
    list(APPEND PROTO_GEN_SRCS ${proto_src})
    list(APPEND GRPC_GEN_HDRS ${grpc_hdr})
    list(APPEND GRPC_GEN_SRCS ${grpc_src})

    add_custom_command(
        OUTPUT ${proto_hdr} ${proto_src} ${grpc_hdr} ${grpc_src}
        COMMAND protobuf::protoc
        --proto_path=${PROTO_DIR}
        --cpp_out=${GENERATED_PROTO_DIR}
        --grpc_out=${GENERATED_PROTO_DIR}
        --plugin=protoc-gen-grpc=$<TARGET_FILE:gRPC::grpc_cpp_plugin>
        ${proto_file}
        DEPENDS ${proto_file} protobuf::protoc gRPC::grpc_cpp_plugin
        COMMENT "Compiling Protobuf & gRPC: ${proto_name}.proto"
    )
endforeach()

include_directories(
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${GENERATED_PROTO_DIR}
    ${OPENSSL_INCLUDE_DIR}
    ${LUAJIT_INCLUDE_DIRS}
)
include_directories(SYSTEM
    ${CMAKE_CURRENT_SOURCE_DIR}/third_party/wasm3/source
)

if(NOT TARGET blackbox::blackbox)
    add_library(blackbox::blackbox SHARED IMPORTED GLOBAL)
    set_target_properties(blackbox::blackbox PROPERTIES
        IMPORTED_LOCATION "${BLACKBOX_LIB}"
        INTERFACE_INCLUDE_DIRECTORIES "/usr/local/include"
    )
endif()

if(NOT TARGET xinfer::xinfer)
    add_library(xinfer::xinfer SHARED IMPORTED GLOBAL)
    set_target_properties(xinfer::xinfer PROPERTIES
        IMPORTED_LOCATION "${XINFER_LIB}"
        INTERFACE_INCLUDE_DIRECTORIES "/usr/local/include"
    )
endif()

option(SENTINEL_ENABLE_01_SIEM "Enable [01] SIEM Core Log Correlation" ON)
option(SENTINEL_ENABLE_02_UEBA "Enable [02] User & Entity Behavior Analytics" ON)
option(SENTINEL_ENABLE_03_NDR "Enable [03] Network Detection & Response" ON)
option(SENTINEL_ENABLE_04_IDS_IPS "Enable [04] Intrusion Detection & Prevention" ON)
option(SENTINEL_ENABLE_05_WAF "Enable [05] Web App & API Defense" ON)
option(SENTINEL_ENABLE_06_EDR "Enable [06] Endpoint Detection & Response" ON)
option(SENTINEL_ENABLE_07_EPP_NGAV "Enable [07] Antivirus & File Entropy" ON)
option(SENTINEL_ENABLE_08_NAC "Enable [08] Network Access Control" ON)
option(SENTINEL_ENABLE_09_CWPP "Enable [09] Container eBPF Syscall Guard" ON)
option(SENTINEL_ENABLE_10_BAD "Enable [10] Bot & Automated Abuse Defense" ON)
option(SENTINEL_ENABLE_11_RASP "Enable [11] Runtime App Self-Protection" ON)
option(SENTINEL_ENABLE_12_ITDR "Enable [12] Identity Threat Detection & Response" ON)
option(SENTINEL_ENABLE_13_DDOS "Enable [13] Hardware Line-Rate DDoS Mitigation" ON)
option(SENTINEL_ENABLE_14_ATO "Enable [14] Account Takeover Defense" ON)
option(SENTINEL_ENABLE_15_NGFW "Enable [15] Next-Generation Firewall DPI" ON)
option(SENTINEL_ENABLE_16_CDR "Enable [16] Content Disarm & Reconstruction" ON)
option(SENTINEL_ENABLE_17_IOT_SEC "Enable [17] IoT & Medical Device (IoMT) Defense" ON)
option(SENTINEL_ENABLE_18_CPS_SEC "Enable [18] Cyber-Physical & SCADA OT Defense" ON)
option(SENTINEL_ENABLE_19_SWG "Enable [19] Secure Web Gateway" ON)
option(SENTINEL_ENABLE_20_FSE "Enable [20] Firmware Security Evaluation" ON)
option(SENTINEL_ENABLE_21_SIDE_CHANNEL "Enable [21] Hardware Side-Channel Defense" ON)
option(SENTINEL_ENABLE_22_DFIR "Enable [22] Digital Forensics & Evidence Carver" ON)
option(SENTINEL_ENABLE_23_AI_TRISM "Enable [23] AI Prompt Firewall & LLM Guard" ON)
option(SENTINEL_ENABLE_24_ZTNA "Enable [24] Zero Trust Network Access" ON)
option(SENTINEL_ENABLE_25_FDP "Enable [25] Fraud Detection & Prevention" ON)
option(SENTINEL_ENABLE_26_DDP "Enable [26] Distributed Deception Honeypots" ON)

set(SENTINEL_MODULE_LIBRARIES "")

macro(register_sentinel_module MODULE_OPT MODULE_DIR MODULE_TARGET)
    if(${MODULE_OPT})
        add_subdirectory(${MODULE_DIR})
        list(APPEND SENTINEL_MODULE_LIBRARIES ${MODULE_TARGET})
        add_compile_definitions(${MODULE_OPT})
    endif()
endmacro()

register_sentinel_module(SENTINEL_ENABLE_01_SIEM src/modules/01_siem_core sentinel_module_siem_core)
register_sentinel_module(SENTINEL_ENABLE_02_UEBA src/modules/02_ueba sentinel_module_ueba)
register_sentinel_module(SENTINEL_ENABLE_03_NDR src/modules/03_ndr sentinel_module_ndr)
register_sentinel_module(SENTINEL_ENABLE_04_IDS_IPS src/modules/04_ids_ips sentinel_module_ids_ips)
register_sentinel_module(SENTINEL_ENABLE_05_WAF src/modules/05_waf sentinel_module_waf)
register_sentinel_module(SENTINEL_ENABLE_06_EDR src/modules/06_edr sentinel_module_edr)
register_sentinel_module(SENTINEL_ENABLE_07_EPP_NGAV src/modules/07_epp_ngav sentinel_module_epp_ngav)
register_sentinel_module(SENTINEL_ENABLE_08_NAC src/modules/08_nac sentinel_module_nac)
register_sentinel_module(SENTINEL_ENABLE_09_CWPP src/modules/09_cwpp sentinel_module_cwpp)
register_sentinel_module(SENTINEL_ENABLE_10_BAD src/modules/10_bad sentinel_module_bad)
register_sentinel_module(SENTINEL_ENABLE_11_RASP src/modules/11_rasp sentinel_module_rasp)
register_sentinel_module(SENTINEL_ENABLE_12_ITDR src/modules/12_itdr sentinel_module_itdr)
register_sentinel_module(SENTINEL_ENABLE_13_DDOS src/modules/13_ddos sentinel_module_ddos)
register_sentinel_module(SENTINEL_ENABLE_14_ATO src/modules/14_ato sentinel_module_ato)
register_sentinel_module(SENTINEL_ENABLE_15_NGFW src/modules/15_ngfw sentinel_module_ngfw)
register_sentinel_module(SENTINEL_ENABLE_16_CDR src/modules/16_cdr sentinel_module_cdr)
register_sentinel_module(SENTINEL_ENABLE_17_IOT_SEC src/modules/17_iot_sec sentinel_module_iot_sec)
register_sentinel_module(SENTINEL_ENABLE_18_CPS_SEC src/modules/18_cps_sec sentinel_module_cps_sec)
register_sentinel_module(SENTINEL_ENABLE_19_SWG src/modules/19_swg sentinel_module_swg)
register_sentinel_module(SENTINEL_ENABLE_20_FSE src/modules/20_fse sentinel_module_fse)
register_sentinel_module(SENTINEL_ENABLE_21_SIDE_CHANNEL src/modules/21_side_channel sentinel_module_side_channel)
register_sentinel_module(SENTINEL_ENABLE_22_DFIR src/modules/22_dfir sentinel_module_dfir)
register_sentinel_module(SENTINEL_ENABLE_23_AI_TRISM src/modules/23_ai_trism sentinel_module_ai_trism)
register_sentinel_module(SENTINEL_ENABLE_24_ZTNA src/modules/24_ztna sentinel_module_ztna)
register_sentinel_module(SENTINEL_ENABLE_25_FDP src/modules/25_fdp sentinel_module_fdp)
register_sentinel_module(SENTINEL_ENABLE_26_DDP src/modules/26_ddp sentinel_module_ddp)

set(SENTINEL_SOURCES
    src/main.cpp
    src/core/ZtpTokenAgent.cpp
    src/sbom/SbomScanner.cpp
    src/hardware/tpm_enrollment.cpp
    src/modules/18_cps_sec/ActuatorWearTracker.cpp
    src/modules/26_ddp/VipInterfaceManager.cpp
    src/modules/22_dfir/PcapBufferCarver.cpp
    src/nexus/SimulationModeController.cpp
    src/core/LicenseManager.cpp
    src/core/orchestrator.cpp
    src/core/config_manager.cpp
    src/plugin_manager.cpp
    src/api/auth_manager.cpp
    src/api/rest_controller.cpp
    src/api/ws_streamer.cpp
    src/hardware/hw_monitor.cpp
    src/hardware/tpm_license.cpp
    src/exporter/report_generator.cpp
    src/nexus/NexusUplink.cpp
    src/nexus/KernelDropInjector.cpp
    src/sdk/NativePluginLoader.cpp
    src/sdk/LuaHotReloadEngine.cpp
    src/sdk/WasmSandbox.cpp
    src/sdk/PluginSupervisor.cpp
    src/nexus/DynamicRuleReceiver.cpp
    src/ai/ModelRouter.cpp
    src/ai/ThreatCorrelator.cpp
    src/ingress/IngressManager.cpp
    ${PROTO_GEN_SRCS}
    ${GRPC_GEN_SRCS}
)

if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/src/subsystems/trism_firewall.cpp")
    list(APPEND SENTINEL_SOURCES src/subsystems/trism_firewall.cpp)
endif()

add_executable(sentinel ${SENTINEL_SOURCES})

target_link_libraries(sentinel PRIVATE
    ${SENTINEL_MODULE_LIBRARIES}
    ${BLACKBOX_LIB}
    ${XINFER_LIB}
    ${SENTINELFS_LIB}
    ${SQLITE3_LIB}
    ${BPF_LIB}
    ${ELF_LIB}
    z
    ${CMAKE_DL_LIBS}
    OpenSSL::SSL
    OpenSSL::Crypto
    Threads::Threads
    protobuf::libprotobuf
    gRPC::grpc++
    gRPC::grpc++_reflection
    ${LUAJIT_LIBRARIES}
    ${CMAKE_CURRENT_SOURCE_DIR}/third_party/wasm3/build/source/libm3.a
)
if(SentinelCenturyPillars_FOUND)
    target_link_libraries(sentinel PRIVATE SentinelCenturyPillars::sentinel_century_pillars)
    target_compile_definitions(sentinel PRIVATE SENTINEL_HAS_CENTURY_PILLARS=1)
endif()

set_target_properties(sentinel PROPERTIES
    BUILD_WITH_INSTALL_RPATH TRUE
    INSTALL_RPATH "/usr/local/lib"
)

macro(add_sentinel_plugin PLUGIN_TARGET SOURCE_FILE)
    add_library(${PLUGIN_TARGET} SHARED ${SOURCE_FILE})
    target_link_libraries(${PLUGIN_TARGET} PRIVATE blackbox::blackbox)
endmacro()

add_sentinel_plugin(sentinel_plugin_scada_modbus src/plugins/scada_modbus_plugin.cpp)
add_sentinel_plugin(sentinel_plugin_active_deception src/plugins/active_deception_plugin.cpp)
add_sentinel_plugin(sentinel_plugin_pcap_carver src/plugins/pcap_carver_plugin.cpp)
add_sentinel_plugin(sentinel_plugin_dnp3_grid src/plugins/dnp3_grid_plugin.cpp)
add_sentinel_plugin(sentinel_plugin_profinet src/plugins/profinet_inspector_plugin.cpp)
add_sentinel_plugin(sentinel_plugin_s7comm src/plugins/s7comm_opcua_plugin.cpp)
add_sentinel_plugin(sentinel_plugin_cef_forwarder src/plugins/cef_forwarder_plugin.cpp)
add_sentinel_plugin(sentinel_plugin_firewall_sync src/plugins/firewall_sync_plugin.cpp)
add_sentinel_plugin(sentinel_plugin_llm_summarizer src/plugins/llm_summarizer_plugin.cpp)
add_sentinel_plugin(sentinel_plugin_mavlink src/plugins/mavlink_inspector_plugin.cpp)
add_sentinel_plugin(sentinel_plugin_ais_maritime src/plugins/ais_maritime_plugin.cpp)
add_sentinel_plugin(sentinel_plugin_rtsp_correlator src/plugins/rtsp_vision_correlator_plugin.cpp)
add_sentinel_plugin(sentinel_plugin_gpio_siren src/plugins/gpio_siren_plugin.cpp)
add_sentinel_plugin(sentinel_plugin_dicom_medical src/plugins/dicom_medical_plugin.cpp)
add_sentinel_plugin(sentinel_plugin_bacnet src/plugins/bacnet_inspector_plugin.cpp)
add_sentinel_plugin(sentinel_plugin_ad_correlator src/plugins/ad_correlator_plugin.cpp)
add_sentinel_plugin(sentinel_plugin_webhook src/plugins/webhook_dispatcher_plugin.cpp)
add_sentinel_plugin(sentinel_plugin_plc_decoy src/plugins/plc_decoy_plugin.cpp)
add_sentinel_plugin(sentinel_plugin_evidence_locker src/plugins/evidence_locker_plugin.cpp)
add_sentinel_plugin(sentinel_plugin_memory_dump src/plugins/memory_dump_plugin.cpp)
add_sentinel_plugin(sentinel_plugin_auditd_reconstructor src/plugins/auditd_reconstructor_plugin.cpp)
add_sentinel_plugin(sentinel_plugin_admin_portal_trap src/plugins/admin_portal_trap_plugin.cpp)
add_sentinel_plugin(sentinel_plugin_canary_file src/plugins/canary_file_plugin.cpp)
add_sentinel_plugin(sentinel_plugin_stanag_link16 src/plugins/stanag_link16_plugin.cpp)
add_sentinel_plugin(sentinel_plugin_eta_traffic src/plugins/eta_traffic_plugin.cpp)
add_sentinel_plugin(sentinel_plugin_ueba_analytics src/plugins/ueba_analytics_plugin.cpp)
add_sentinel_plugin(sentinel_plugin_dns_tunneling src/plugins/dns_tunneling_plugin.cpp)
add_sentinel_plugin(sentinel_plugin_onvif_tamper src/plugins/onvif_tamper_plugin.cpp)
add_sentinel_plugin(sentinel_plugin_nmea_marine src/plugins/nmea_marine_plugin.cpp)
add_sentinel_plugin(sentinel_plugin_hl7_hospital src/plugins/hl7_hospital_plugin.cpp)

target_link_libraries(sentinel_plugin_evidence_locker PRIVATE OpenSSL::Crypto)
target_link_libraries(sentinel_plugin_canary_file PRIVATE OpenSSL::Crypto)
target_link_libraries(sentinel_plugin_pcap_carver PRIVATE OpenSSL::Crypto)

install(TARGETS
    sentinel
    sentinel_plugin_scada_modbus
    sentinel_plugin_active_deception
    sentinel_plugin_pcap_carver
    sentinel_plugin_dnp3_grid
    sentinel_plugin_profinet
    sentinel_plugin_s7comm
    sentinel_plugin_cef_forwarder
    sentinel_plugin_firewall_sync
    sentinel_plugin_llm_summarizer
    sentinel_plugin_mavlink
    sentinel_plugin_ais_maritime
    sentinel_plugin_rtsp_correlator
    sentinel_plugin_gpio_siren
    sentinel_plugin_dicom_medical
    sentinel_plugin_bacnet
    sentinel_plugin_ad_correlator
    sentinel_plugin_webhook
    sentinel_plugin_plc_decoy
    sentinel_plugin_evidence_locker
    sentinel_plugin_memory_dump
    sentinel_plugin_auditd_reconstructor
    sentinel_plugin_admin_portal_trap
    sentinel_plugin_canary_file
    sentinel_plugin_stanag_link16
    sentinel_plugin_eta_traffic
    sentinel_plugin_ueba_analytics
    sentinel_plugin_dns_tunneling
    sentinel_plugin_onvif_tamper
    sentinel_plugin_nmea_marine
    sentinel_plugin_hl7_hospital
    DESTINATION /usr/local/bin
)

add_executable(test_module_ndr_ids examples/01_test_module_ndr_ids.cpp)
target_link_libraries(test_module_ndr_ids PRIVATE
    sentinel_module_ndr
    sentinel_module_ids_ips
    ${BLACKBOX_LIB}
    ${XINFER_LIB}
    Threads::Threads
)

add_executable(test_module_waf examples/02_test_module_waf.cpp)
target_link_libraries(test_module_waf PRIVATE
    sentinel_module_waf
    ${BLACKBOX_LIB}
    ${XINFER_LIB}
    Threads::Threads
)

add_executable(test_module_ai_trism examples/03_test_module_ai_trism.cpp)
target_link_libraries(test_module_ai_trism PRIVATE
    sentinel_module_ai_trism
    ${BLACKBOX_LIB}
    ${XINFER_LIB}
    Threads::Threads
)

add_executable(test_module_cps_scada examples/04_test_module_cps_scada.cpp)
target_link_libraries(test_module_cps_scada PRIVATE
    sentinel_module_cps_sec
    ${BLACKBOX_LIB}
    ${XINFER_LIB}
    Threads::Threads
)

add_executable(test_extensibility
    examples/05_test_extensibility_engine.cpp
    src/sdk/NativePluginLoader.cpp
    src/sdk/LuaHotReloadEngine.cpp
    src/sdk/WasmSandbox.cpp
    src/sdk/PluginSupervisor.cpp
    src/nexus/KernelDropInjector.cpp
)
target_link_libraries(test_extensibility PRIVATE
    ${LUAJIT_LIBRARIES}
    ${BPF_LIB}
    ${ELF_LIB}
    OpenSSL::Crypto
    Threads::Threads
    ${CMAKE_DL_LIBS}
    ${CMAKE_CURRENT_SOURCE_DIR}/third_party/wasm3/build/source/libm3.a
)
if(SentinelCenturyPillars_FOUND)
    target_link_libraries(test_extensibility PRIVATE SentinelCenturyPillars::sentinel_century_pillars)
    target_compile_definitions(test_extensibility PRIVATE SENTINEL_HAS_CENTURY_PILLARS=1)
endif()

add_executable(sentinel_plugin_pack tools/sdk/sentinel_plugin_pack.cpp)
target_link_libraries(sentinel_plugin_pack PRIVATE ${SENTINELFS_LIB} OpenSSL::Crypto)
set_target_properties(sentinel_plugin_pack PROPERTIES OUTPUT_NAME "sentinel-plugin-pack")

add_executable(nexus_rule_broadcaster
    tools/nexus_rule_broadcaster.cpp
    src/nexus/DynamicRuleReceiver.cpp
)
target_link_libraries(nexus_rule_broadcaster PRIVATE OpenSSL::Crypto Threads::Threads)
set_target_properties(nexus_rule_broadcaster PROPERTIES OUTPUT_NAME "nexus-rule-broadcaster")

install(TARGETS sentinel_plugin_pack nexus_rule_broadcaster DESTINATION /usr/local/bin)

add_executable(sentinel_artifact tools/sdk/sentinel_artifact.cpp)
target_link_libraries(sentinel_artifact PRIVATE ${SENTINELFS_LIB} OpenSSL::Crypto)
set_target_properties(sentinel_artifact PROPERTIES OUTPUT_NAME "sentinel-artifact")

install(TARGETS sentinel_artifact DESTINATION /usr/local/bin)
install(CODE "execute_process(COMMAND ${CMAKE_COMMAND} -E create_symlink sentinel-artifact /usr/local/bin/sentinel-spkg)")

set(SENTINEL_CTL_SOURCES
    tools/sentinel_ctl.cpp
    src/hardware/tpm_enrollment.cpp
)

if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/src/subsystems/trism_firewall.cpp")
    list(APPEND SENTINEL_CTL_SOURCES src/subsystems/trism_firewall.cpp)
endif()

add_executable(sentinel_ctl ${SENTINEL_CTL_SOURCES})
target_link_libraries(sentinel_ctl PRIVATE
    ${SENTINELFS_LIB}
    Threads::Threads
    OpenSSL::SSL
    OpenSSL::Crypto
)
set_target_properties(sentinel_ctl PROPERTIES OUTPUT_NAME "sentinel-ctl")

install(TARGETS sentinel_ctl DESTINATION /usr/local/bin)

if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/plugins/ccsds_guard.cpp")
    add_executable(ccsds_guard plugins/ccsds_guard.cpp)
    set_target_properties(ccsds_guard PROPERTIES OUTPUT_NAME "ccsds-guard")
    install(TARGETS ccsds_guard DESTINATION /usr/local/bin)
endif()

# -------------------------------------------------------------------
# CTest Verification Targets (Managed Strictly Inside CMake)
# -------------------------------------------------------------------
enable_testing()

add_executable(test_ebpf_vaccine_f15
    examples/06_test_ebpf_vaccine_f15.cpp
    src/nexus/KernelDropInjector.cpp
)
target_link_libraries(test_ebpf_vaccine_f15 PRIVATE
    OpenSSL::Crypto
    Threads::Threads
)
add_test(NAME TestEbpfVaccineF15 COMMAND test_ebpf_vaccine_f15)

add_executable(test_active_deception_c6
    examples/07_test_active_deception_c6.cpp
)
add_dependencies(test_active_deception_c6 sentinel_plugin_active_deception)
target_compile_definitions(test_active_deception_c6 PRIVATE
    ACTIVE_DECEPTION_PLUGIN_PATH="$<TARGET_FILE:sentinel_plugin_active_deception>"
)
target_link_libraries(test_active_deception_c6 PRIVATE
    blackbox::blackbox
    ${CMAKE_DL_LIBS}
)
add_test(NAME TestActiveDeceptionC6 COMMAND test_active_deception_c6)

add_executable(test_b1_b6_offline
    examples/08_test_b1_b6_offline.cpp
    ${PROTO_GEN_SRCS}
)
target_link_libraries(test_b1_b6_offline PRIVATE
    sentinel_module_ai_trism
    blackbox::blackbox
    protobuf::libprotobuf
    Threads::Threads
)
add_test(NAME TestB1B6Offline COMMAND test_b1_b6_offline)

add_executable(test_plugin_supervisor_cartridges
    examples/09_test_plugin_supervisor_cartridges.cpp
    src/sdk/NativePluginLoader.cpp
    src/sdk/LuaHotReloadEngine.cpp
    src/sdk/WasmSandbox.cpp
    src/sdk/PluginSupervisor.cpp
    src/nexus/KernelDropInjector.cpp
)
target_link_libraries(test_plugin_supervisor_cartridges PRIVATE
    ${LUAJIT_LIBRARIES}
    ${BPF_LIB}
    ${ELF_LIB}
    OpenSSL::Crypto
    Threads::Threads
    ${CMAKE_DL_LIBS}
    ${CMAKE_CURRENT_SOURCE_DIR}/third_party/wasm3/build/source/libm3.a
)
if(SentinelCenturyPillars_FOUND)
    target_link_libraries(test_plugin_supervisor_cartridges PRIVATE SentinelCenturyPillars::sentinel_century_pillars)
    target_compile_definitions(test_plugin_supervisor_cartridges PRIVATE SENTINEL_HAS_CENTURY_PILLARS=1)
endif()
add_test(NAME TestPluginSupervisorCartridges COMMAND test_plugin_supervisor_cartridges)

add_executable(test_threat_correlator_frontier
    examples/10_test_threat_correlator_frontier.cpp
    src/ai/ThreatCorrelator.cpp
)
if(SentinelCenturyPillars_FOUND)
    target_link_libraries(test_threat_correlator_frontier PRIVATE SentinelCenturyPillars::sentinel_century_pillars)
    target_compile_definitions(test_threat_correlator_frontier PRIVATE SENTINEL_HAS_CENTURY_PILLARS=1)
endif()
add_test(NAME TestThreatCorrelatorFrontier COMMAND test_threat_correlator_frontier)


add_executable(test_modules_hardened
    examples/11_test_modules_hardened.cpp
)
target_link_libraries(test_modules_hardened PRIVATE
    sentinel_module_swg
    sentinel_module_side_channel
    sentinel_module_fdp
    sentinel_module_nac
    sentinel_module_cwpp
    sentinel_module_bad
    sentinel_module_itdr
    sentinel_module_ngfw
    sentinel_module_ueba
    sentinel_module_ndr
    sentinel_module_ato
    sentinel_module_ids_ips
    sentinel_module_waf
    sentinel_module_edr
    sentinel_module_epp_ngav
    sentinel_module_cps_sec
    sentinel_module_ztna
    sentinel_module_ddp
    sentinel_module_ddos
    sentinel_module_cdr
    sentinel_module_rasp
    sentinel_module_fse
    blackbox::blackbox
    Threads::Threads
)
add_test(NAME TestModulesHardened COMMAND test_modules_hardened)



add_executable(test_udp_ingress_and_model_router
    examples/12_test_udp_ingress_and_model_router.cpp
    src/ingress/IngressManager.cpp
    src/ai/ModelRouter.cpp
    src/ai/ThreatCorrelator.cpp
    src/sdk/NativePluginLoader.cpp
    src/sdk/LuaHotReloadEngine.cpp
    src/sdk/WasmSandbox.cpp
    src/sdk/PluginSupervisor.cpp
    src/nexus/KernelDropInjector.cpp
)
target_link_libraries(test_udp_ingress_and_model_router PRIVATE
    ${LUAJIT_LIBRARIES}
    ${BPF_LIB}
    ${ELF_LIB}
    OpenSSL::Crypto
    ${BLACKBOX_LIB}
    ${XINFER_LIB}
    ${SENTINELFS_LIB}
    Threads::Threads
    ${CMAKE_DL_LIBS}
    ${CMAKE_CURRENT_SOURCE_DIR}/third_party/wasm3/build/source/libm3.a
)
if(SentinelCenturyPillars_FOUND)
    target_link_libraries(test_udp_ingress_and_model_router PRIVATE SentinelCenturyPillars::sentinel_century_pillars)
    target_compile_definitions(test_udp_ingress_and_model_router PRIVATE SENTINEL_HAS_CENTURY_PILLARS=1)
endif()
add_test(NAME TestUdpIngressAndModelRouter COMMAND test_udp_ingress_and_model_router)