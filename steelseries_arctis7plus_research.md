# SteelSeries Arctis 7+ USB HID Protocol Reverse Engineering

**Author:** Mason  
**Date:** May 2026  
**Device:** SteelSeries Arctis 7+ Wireless Headset (VID: 0x1038, PID: 0x2212)  
**Tools:** Wireshark + USBPcap, Python 3.12, Scapy  

---

## Summary

This research documents the reverse engineering of the undocumented USB HID communication protocol between the SteelSeries Arctis 7+ wireless dongle and SteelSeries GG software on Windows. Through passive USB traffic capture and automated byte-differential analysis, I identified the device's interface structure, polling mechanism, firmware version reporting, and button event encoding.

---

## Device Interface Map

The Arctis 7+ USB dongle (PID 0x2212, firmware rev 0x0110) presents as a USB Composite Device exposing four interfaces:

| Interface | Class | Usage Page | Description |
|-----------|-------|------------|-------------|
| MI_00 | Audio (0x01) | - | USB audio device (headset audio) |
| MI_03 | HID (0x03) | 0xFFC0 | Vendor-defined (proprietary command channel) |
| MI_04 | HID (0x03) | 0x000C | Consumer control (volume, media keys) |
| MI_05 | HID (0x03) | 0xFF00 | Vendor-defined (secondary proprietary channel) |

The two vendor-defined interfaces (FFC0 and FF00) are undocumented and used exclusively by SteelSeries GG software.

---

## Polling Mechanism

SteelSeries GG software continuously polls the device via the MI_03 interface at approximately **1ms intervals** using USB HID SET_REPORT requests. The device responds with interrupt transfer packets.

**Host → Device (27 bytes):**
```
1b 00 10 30 77 2c 81 c1  ff ff 00 00 00 09 00
00 01 00 12 00 81 01 00  00 00 00
```

**Device → Host (43 bytes):**
```
1b 00 10 20 77 2c 81 c1  ff ff 00 00 00 09 00
01 01 00 14 00 81 01 08  00 00 00 00 05 00 01
```

Key observations:
- Bytes 3-5 function as a rolling timestamp/counter
- The device reports firmware version string `0.01.010.000` in extended interrupt packets
- GG holds an exclusive lock on MI_03, blocking direct third-party access

---

## Button Event Protocol

Using automated byte-differential analysis across multiple captures, I identified the button state encoding in the device response packets.

### State Machine

Every button press/release cycle produces a distinct 4-packet sequence on MI_03:

| Packet | byte16 | byte19 | byte21 | Meaning |
|--------|--------|--------|--------|---------|
| N | 0x00 | 0x17 | 0x01 | Button press detected |
| N+1 | 0x01 | 0x17 | 0x01 | Press confirmed |
| N+2 | 0x00 | 0x17 | 0x81 | Button release detected |
| N+3 | 0x01 | 0x17 | 0x81 | Release confirmed |

### Key Byte Mappings

| Byte | Value | Meaning |
|------|-------|---------|
| byte19 | 0x17 | Button event identifier |
| byte19 | 0x14/0x15 | Normal polling state |
| byte21 | 0x01 | Button pressed |
| byte21 | 0x81 | Button released |
| byte16 | 0x00/0x01 | Alternating confirmation flag |

### Normal Idle State
During idle polling with no user interaction:
- byte19 = 0x14 (standard) or 0x15 (alternate)
- byte21 = 0x01 or 0x81
- byte16 alternates 0x00/0x01 each poll cycle

---

## Firmware Version Disclosure

The device broadcasts its firmware version in extended 91-byte interrupt packets without authentication or encryption:

```
Firmware string: 0.01.010.000
Location: bytes 18-29 of extended interrupt response (ASCII encoded)
```

This information is transmitted continuously and is accessible to any process monitoring USB traffic.

---

## Security Observations

1. **No authentication on vendor interfaces** - MI_03 and MI_05 accept commands without any challenge/response authentication
2. **Exclusive driver lock** - GG holds an exclusive lock on MI_03, which functions as a single point of failure; crashing GG releases the lock and allows third-party access
3. **Plaintext firmware version** - Device continuously broadcasts firmware version in cleartext
4. **Undocumented command surface** - The FFC0 and FF00 usage page interfaces have no public documentation; the full command set is unknown and potentially exploitable

---

## Methodology

### Tools
- **Wireshark 4.6.6** with USBPcap for USB traffic capture
- **Python 3.12** with Scapy for automated packet analysis
- **Windows PowerShell** for device enumeration via PnP APIs

### Process
1. Enumerated all USB interfaces using `Get-WmiObject Win32_USBControllerDevice`
2. Identified vendor-defined interfaces via `Get-PnpDeviceProperty` with HardwareId keys
3. Captured USB traffic with Wireshark filtering on device address
4. Wrote automated byte-differential analysis script to identify state changes
5. Correlated byte changes with physical button interactions to map protocol

### Analysis Script

```python
from scapy.all import rdpcap, raw

packets = rdpcap('capture.pcapng')

raw_list = []
for pkt in packets:
    try:
        raw_list.append(bytes(raw(pkt)))
    except:
        pass

prev = None
for i, b in enumerate(raw_list):
    if prev and len(b) == len(prev) and len(b) > 21:
        if b[16] != prev[16]:
            print(f"Packet {i}: byte16 {hex(prev[16])}->{hex(b[16])} | byte19={hex(b[19])} byte21={hex(b[21])}")
    prev = b
```

---

## Future Research

- [ ] Map full command set for MI_03 FFC0 interface by intercepting all GG software interactions
- [ ] Identify EQ and ChatMix command bytes via differential analysis during GG setting changes
- [ ] Test whether button events can be injected by replaying the 4-packet sequence
- [ ] Analyze MI_05 FF00 interface - purpose currently unknown
- [ ] RF layer analysis of 2.4GHz communication between headset and dongle (pending NRF24L01 module)
- [ ] Firmware update channel analysis - determine if updates are cryptographically signed

---

## Disclosure

This research was conducted on personally owned hardware for educational and security research purposes. No vulnerabilities have been reported to SteelSeries at time of writing. Findings will be submitted for responsible disclosure.

This was part of research on attempting a 2.4GHz wireless HID injection attack surface analysis - specifically investigating whether consumer wireless peripherals expose exploitable protocol weaknesses that could allow unauthorized HID command injection without physical access to the target system.

Artificial Intelligence was used in the making of this report, however is not a reflection of the work.

---

## References

- USB HID Usage Tables 1.3 - usb.org
- SteelSeries GG Software - steelseries.com
- Wireshark USBPcap documentation
- Windows PnP Device Property Keys - Microsoft Docs
