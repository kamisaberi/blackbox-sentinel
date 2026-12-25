#include "modbus_parser.hpp"
#include <arpa/inet.h>
#include <cstring>

namespace sentinel::modules::cps_sec
{
    namespace
    {
        uint16_t read_be16(const uint8_t *p)
        {
            uint16_t net = 0;
            std::memcpy(&net, p, sizeof(net));
            return ntohs(net);
        }
    } // namespace

    ModbusFrame ModbusParser::parse_mbap(const uint8_t *raw_bytes, size_t size)
    {
        ModbusFrame f;
        // MBAP header is 7 bytes minimum + 1-byte PDU function code.
        if (!raw_bytes || size < 8)
            return f;

        f.transaction_id = read_be16(raw_bytes + 0);
        f.protocol_id = read_be16(raw_bytes + 2);
        f.length = read_be16(raw_bytes + 4);
        f.unit_id = raw_bytes[6];
        f.function_code = raw_bytes[7];

        // Modbus TCP MBAP length covers unit_id + PDU (2..254 bytes) and must fit inside buffer.
        const bool len_ok = (f.length >= 2U && f.length <= 254U &&
                             (static_cast<size_t>(f.length) + 6U) <= size);

        if (size >= 12)
        {
            f.reference_address = read_be16(raw_bytes + 8);
            f.value_or_count = read_be16(raw_bytes + 10);
        }

        f.valid = (f.protocol_id == 0x0000U) && len_ok;
        return f;
    }

    bool ModbusParser::is_write_function(uint8_t fc)
    {
        // Write Single Coil (0x05), Write Single Register (0x06),
        // Write Multiple Coils (0x0F), Write Multiple Registers (0x10).
        return (fc == 0x05 || fc == 0x06 || fc == 0x0F || fc == 0x10);
    }

} // namespace sentinel::modules::cps_sec