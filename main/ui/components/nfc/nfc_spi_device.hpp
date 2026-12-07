#pragma once

// Linux spidev-based driver for ST25R3916 NFC SPI HAT.
// Implements ISO14443A card detection (REQA → anti-collision → UID).
// Protocol reference: ST25R3916 datasheet, ST RFAL source (rfal_rfst25r3916.h).

#include "nfc_models.hpp"
#include "nfc_i2c_device.hpp"  // reuse I2cCardInfo
#include "nfc_hex_logger.hpp"

#include <cerrno>
#include <cctype>
#include <cstdint>
#include <cstring>
#include <cstdio>
#include <cstdlib>
#include <algorithm>
#include <array>
#include <atomic>
#include <functional>
#include <string>
#include <vector>
#include <utility>

#if defined(__linux__)
#include <fcntl.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <linux/spi/spidev.h>
#include <linux/gpio.h>
#if __has_include(<linux/i2c-dev.h>)
#include <linux/i2c-dev.h>
#define NFC_SPI_HAS_I2CDEV 1
#else
#define NFC_SPI_HAS_I2CDEV 0
#endif
#endif

#include <chrono>
#include <thread>

namespace nfc_app {

// ─── ST25R3916 register addresses ────────────────────────────────────────────
namespace st25r_reg {
    static constexpr uint8_t IO_CONF1            = 0x00;
    static constexpr uint8_t IO_CONF2            = 0x01;
    static constexpr uint8_t OP_CONTROL          = 0x02;
    static constexpr uint8_t MODE               = 0x03;
    static constexpr uint8_t BIT_RATE           = 0x04;
    static constexpr uint8_t ISO14443A_NFC      = 0x05;
    static constexpr uint8_t ISO14443B_1        = 0x06;
    static constexpr uint8_t ISO14443B_2        = 0x07;
    static constexpr uint8_t PASSIVE_TARGET     = 0x08;
    static constexpr uint8_t STREAM_MODE        = 0x09;
    static constexpr uint8_t AUX                = 0x0A;
    static constexpr uint8_t RX_CONF1           = 0x0B;
    static constexpr uint8_t RX_CONF2           = 0x0C;
    static constexpr uint8_t RX_CONF3           = 0x0D;
    static constexpr uint8_t RX_CONF4           = 0x0E;
    static constexpr uint8_t MASK_RX_TIMER      = 0x0F;
    static constexpr uint8_t NO_RESPONSE_TIMER1 = 0x10;
    static constexpr uint8_t NO_RESPONSE_TIMER2 = 0x11;
    static constexpr uint8_t TIMER_EMV_CONTROL  = 0x12;
    static constexpr uint8_t GPT1               = 0x13;
    static constexpr uint8_t GPT2               = 0x14;
    static constexpr uint8_t PPON2              = 0x15;
    static constexpr uint8_t IRQ_MASK_MAIN      = 0x16;
    static constexpr uint8_t IRQ_MASK_TIMER_NFC = 0x17;
    static constexpr uint8_t IRQ_MASK_ERR_WUP   = 0x18;
    static constexpr uint8_t IRQ_MASK_TARGET    = 0x19;
    static constexpr uint8_t IRQ_MAIN           = 0x1A;
    static constexpr uint8_t IRQ_TIMER_NFC      = 0x1B;
    static constexpr uint8_t IRQ_ERR_WUP        = 0x1C;
    static constexpr uint8_t IRQ_TARGET         = 0x1D;
    static constexpr uint8_t FIFO_STATUS1       = 0x1E;
    static constexpr uint8_t FIFO_STATUS2       = 0x1F;
    static constexpr uint8_t COLLISION_STATUS   = 0x20;
    static constexpr uint8_t PASSIVE_TARGET_STATUS = 0x21;
    static constexpr uint8_t NUM_TX_BYTES1      = 0x22;
    static constexpr uint8_t NUM_TX_BYTES2      = 0x23;
    static constexpr uint8_t NFCIP1_BIT_RATE    = 0x24;
    static constexpr uint8_t AD_RESULT          = 0x25;
    static constexpr uint8_t ANT_TUNE_A         = 0x26;
    static constexpr uint8_t ANT_TUNE_B         = 0x27;
    static constexpr uint8_t TX_DRIVER          = 0x28;
    static constexpr uint8_t PT_MOD             = 0x29;
    static constexpr uint8_t FIELD_THRES_ACTV   = 0x2A;
    static constexpr uint8_t FIELD_THRES_DEACTV = 0x2B;
    static constexpr uint8_t REGULATOR_CONTROL  = 0x2C;
    static constexpr uint8_t REGULATOR_RESULT   = 0x2C;
    static constexpr uint8_t IC_IDENTITY        = 0x3F;
}

// ST25R3916 IC Identity values (bits 7:3) from ST's RFAL register definitions.
static constexpr uint8_t ST25R3916_IC_TYPE_MASK  = 0xF8;
static constexpr uint8_t ST25R3916_IC_TYPE_VALUE = 0x28;  // ST25R3916: 5 << 3
static constexpr uint8_t ST25R3916B_IC_TYPE_VALUE = 0x30; // ST25R3916B: 6 << 3

// ST25R3916 direct command opcodes (sent as 0xC0 | cmd)
namespace st25r_cmd {
    static constexpr uint8_t SET_DEFAULT            = 0x01;
    static constexpr uint8_t STOP                   = 0x02;
    static constexpr uint8_t CLEAR                  = STOP;
    static constexpr uint8_t TRANSMIT_WITH_CRC      = 0x04;
    static constexpr uint8_t TRANSMIT_WITHOUT_CRC   = 0x05;
    static constexpr uint8_t TRANSMIT_REQA          = 0x06;
    static constexpr uint8_t TRANSMIT_WUPA          = 0x07;
    static constexpr uint8_t NFCA_INITIAL_RF_COLLISION_AVOID = 0x08;
    static constexpr uint8_t NFCA_RESP_RF_COLLISION_AVOID    = 0x09;
    static constexpr uint8_t GOTO_SENSE             = 0x0D;
    static constexpr uint8_t GOTO_SLEEP             = 0x0E;
    static constexpr uint8_t MASK_RECEIVE_DATA      = 0x10;
    static constexpr uint8_t UNMASK_RECEIVE_DATA    = 0x11;
    static constexpr uint8_t RESET_RXGAIN           = 0x15;
    static constexpr uint8_t ADJUST_REGULATORS      = 0x16;
    static constexpr uint8_t CLEAR_FIFO             = 0x1B;
}

// SPI command byte encoding
static constexpr uint8_t ST25R_SPI_CMD_WRITE_REG  = 0x00; // bits[7:6]=00
static constexpr uint8_t ST25R_SPI_CMD_READ_REG   = 0x40; // bits[7:6]=01
static constexpr uint8_t ST25R_SPI_CMD_FIFO_WRITE = 0x80; // bits[7:6]=10
static constexpr uint8_t ST25R_SPI_CMD_FIFO_READ  = 0x9F; // special
static constexpr uint8_t ST25R_SPI_CMD_DIRECT     = 0xC0; // bits[7:6]=11

// ─────────────────────────────────────────────────────────────────────────────
// NfcSpiDevice — ST25R3916 SPI NFC HAT driver
// ─────────────────────────────────────────────────────────────────────────────
class NfcSpiDevice {
public:
    NfcSpiDevice() = default;
    ~NfcSpiDevice() { close(); }

    bool open(const std::string &spidev_path, std::string *error = nullptr)
    {
#if defined(__linux__)
        close();
        rst_line_unavailable_ = false;
        bss_line_unavailable_ = false;
        power_gate_enabled_ = false;
        power_enable_level_ = -1;
        power_line_target_ = "unset";
        accepted_nonstandard_ic_ = false;
        pi4io_status_ = "not-checked";
        // /dev/spidev0.2 = ST25R3916 on CardputerZero HAT (verified by reference nfc_linux demo).
        // ST25R3916 SPI spec: CPOL=0/CPHA=1 = SPI_MODE_1, 5 MHz max, CS kernel-managed.
        // Read format: [CMD_BYTE | ADDR, 0x00] → rx[1] is the register value (no extra dummy).
        const bool is_st25r_spidev = (spidev_path.find("spidev0.2") != std::string::npos);
        // Other spidev nodes on the CAP bus may belong to a different chip
        // (e.g. a CC1101 sub-GHz radio). Do not drive manual chip-select /
        // control GPIOs there unless explicitly requested.
        lora_compat_profile_ = is_st25r_spidev ? false
            : (parse_env_int("NFC_SPI_LORA_COMPAT_PROFILE", 0) != 0);
        strict_probe_profile_ = is_st25r_spidev ? true
            : (parse_env_int("NFC_SPI_STRICT_PROFILE", lora_compat_profile_ ? 1 : 0) != 0);
        bss_wait_before_transfer_ = (parse_env_int("NFC_SPI_BSS_WAIT_BEFORE_XFER", 0) != 0);
        bss_ready_level_ = parse_env_int("NFC_SPI_BSS_READY_LEVEL", 0);
        bss_xfer_ready_timeout_ms_ = parse_env_int("NFC_SPI_BSS_XFER_READY_TIMEOUT_MS", 0);
        bss_manual_select_ = false;
        bss_active_level_ = 0;
        bss_inactive_level_ = 1;
        bss_select_settle_us_ = 0;
        bss_release_settle_us_ = 0;
        spi_no_cs_enabled_ = false;
        probe_7f00_valid_ = false;
        probe_7f00_ok_ = false;
        probe_7f00_rx0_ = 0x00;
        probe_7f00_rx1_ = 0x00;
        rst_sysfs_gpio_ = -1;
        bss_sysfs_gpio_ = -1;
        irq_sysfs_gpio_ = -1;
        gpio_busy_note_.clear();
        // Assign path before prepare_spi_hat_power_gate so that
        // configure_st25r_control_lines() can detect spidev0.2 via spidev_path_.
        spidev_path_ = spidev_path;
        // Cap CC1101 (ST25R3916 on spidev0.2): use the official power-up
        // sequence (HAT P0/P1 -> GPIO, GPIO26 POWER_EN high, EXT5V on). GPIO26
        // is the Cap's 3.3 V rail, NOT a reset line: the legacy sequence drove
        // it low, which powers the Cap down and can freeze the LCD that shares
        // the SPI bus. NFC_SPI_LEGACY_POWER=1 restores the old behaviour.
        cap_power_profile_ = is_st25r_spidev &&
                             parse_env_int("NFC_SPI_LEGACY_POWER", 0) == 0;
        if (cap_power_profile_) {
            prepare_cap_power();
        } else {
            prepare_spi_hat_power_gate();
        }
        fd_ = ::open(spidev_path.c_str(), O_RDWR);
        if (fd_ < 0) {
            if (error) *error = std::string("open(") + spidev_path + "): " + std::strerror(errno);
            return false;
        }

        // SPI mode is selected by probe candidates below.
        // 8 bits per word
        uint8_t bits = 8;
        if (::ioctl(fd_, SPI_IOC_WR_BITS_PER_WORD, &bits) < 0) {
            if (error) *error = "ioctl SPI_IOC_WR_BITS_PER_WORD failed";
            ::close(fd_); fd_ = -1;
            return false;
        }

        // Give the transceiver rail a short settle window after enabling HAT power.
        sleep_ms(20);

        struct ProbeSnapshot {
            uint8_t ic = 0xFF;
            uint8_t r0 = 0xFF;
            uint8_t r1 = 0xFF;
            uint8_t r2 = 0xFF;
            bool ok = false;
        } best;

        const uint8_t mode_candidates_all[] = {
            // spidev0.2 (ST25R3916): MODE_1 is correct per datasheet and reference demo.
            // Other paths retain legacy MODE_2 first for compatibility.
            static_cast<uint8_t>(parse_env_int("NFC_SPI_MODE0", is_st25r_spidev ? SPI_MODE_1 : SPI_MODE_2)),
            static_cast<uint8_t>(parse_env_int("NFC_SPI_MODE1", SPI_MODE_1)),
            static_cast<uint8_t>(parse_env_int("NFC_SPI_MODE2", SPI_MODE_0)),
            static_cast<uint8_t>(parse_env_int("NFC_SPI_MODE3", SPI_MODE_3)),
        };
        // spidev0.2: 5 MHz (reference-verified). Other paths: 1 MHz conservative probe.
        const uint32_t speed_candidates_all[] = {
            static_cast<uint32_t>(parse_env_int("NFC_SPI_SPEED", is_st25r_spidev ? 5000000u : 1000000u)),
        };
        // spidev0.2: ST25R3916 read = CMD + DUMMY → data in rx[1], no extra dummy byte needed.
        // read_dummy=true means 3-byte transfer; read_dummy=false means 2-byte (correct for ST25R).
        const bool read_dummy_candidates_all[] = {
            parse_env_int("NFC_SPI_READ_DUMMY_FIRST",  is_st25r_spidev ? 0 : 1) != 0,
            parse_env_int("NFC_SPI_READ_DUMMY_SECOND", is_st25r_spidev ? 1 : 0) != 0,
        };

        std::vector<uint8_t> mode_candidates;
        std::vector<uint32_t> speed_candidates;
        std::vector<bool> read_dummy_candidates;
        if (strict_probe_profile_) {
            mode_candidates.push_back(mode_candidates_all[0]);
            speed_candidates.push_back(speed_candidates_all[0]);
            read_dummy_candidates.push_back(read_dummy_candidates_all[0]);
        } else {
            mode_candidates.assign(std::begin(mode_candidates_all), std::end(mode_candidates_all));
            speed_candidates.assign(std::begin(speed_candidates_all), std::end(speed_candidates_all));
            read_dummy_candidates.assign(std::begin(read_dummy_candidates_all), std::end(read_dummy_candidates_all));
        }

        bool opened = false;
        bool expanded_probe = false;
        // Probe writes (SET_DEFAULT, IO_CONF2) are only sent once a read-only
        // IC_IDENTITY read confirms an ST25R3916 is answering. Writing blindly
        // to a foreign SPI slave is dangerous: on a CC1101 the frame
        // [0x01, 0x04] programs IOCFG1 (GDO1 shares the SO/MISO pin), which
        // makes the CC1101 drive MISO even while deselected and corrupts every
        // later transfer on the shared bus until it is power-cycled.
        const bool probe_init_enabled = parse_env_int("NFC_SPI_FLIPPER_PROBE_INIT", 1) != 0;
        auto run_probe = [&](const std::vector<uint8_t> &modes,
                             const std::vector<uint32_t> &speeds,
                             const std::vector<bool> &dummy_opts,
                             bool allow_blind_init) -> bool {
            for (uint8_t mode : modes) {
                for (uint32_t speed : speeds) {
                    uint8_t mode_with_flags = mode;
                    bool no_cs_enabled = false;
                    if (bss_manual_select_) {
                        mode_with_flags = static_cast<uint8_t>(mode_with_flags | SPI_NO_CS);
                        if (::ioctl(fd_, SPI_IOC_WR_MODE, &mode_with_flags) < 0) {
                            mode_with_flags = mode;
                            if (::ioctl(fd_, SPI_IOC_WR_MODE, &mode_with_flags) < 0) continue;
                        } else {
                            no_cs_enabled = true;
                        }
                    } else {
                        if (::ioctl(fd_, SPI_IOC_WR_MODE, &mode_with_flags) < 0) continue;
                    }
                    if (::ioctl(fd_, SPI_IOC_WR_MAX_SPEED_HZ, &speed) < 0) continue;
                    spi_mode_ = mode;
                    spi_no_cs_enabled_ = no_cs_enabled;
                    spi_speed_hz_ = speed;

                    // 2-byte probe: send [0x7F, 0x00] (READ cmd + dummy),
                    // rx[0]=cmd-phase MISO, rx[1]=data-phase MISO (IC identity).
                    if (!probe_7f00_valid_) {
                        uint8_t tx7f[2] = {0x7F, 0x00};
                        uint8_t rx7f[2] = {0x00, 0x00};
                        probe_7f00_ok_ = spi_transfer(tx7f, rx7f, sizeof(tx7f));

                        probe_7f00_rx0_ = rx7f[0];
                        probe_7f00_rx1_ = rx7f[1];
                        probe_7f00_valid_ = true;
                        char msg[160];
                        std::snprintf(msg, sizeof(msg),
                            "probe 0x7F00 mode=%u speed=%u no_cs=%u -> [%02X %02X] ok=%u",
                            static_cast<unsigned>(spi_mode_),
                            static_cast<unsigned>(spi_speed_hz_),
                            spi_no_cs_enabled_ ? 1u : 0u,
                            static_cast<unsigned>(probe_7f00_rx0_),
                            static_cast<unsigned>(probe_7f00_rx1_),
                            probe_7f00_ok_ ? 1u : 0u);
                        NfcHexLog::get().log_event("SPI", msg);
                    }

                    for (bool with_dummy : dummy_opts) {
                        read_reg_with_dummy_ = with_dummy;
                        uint8_t pre_ic = 0;
                        bool pre_ok = read_reg(st25r_reg::IC_IDENTITY, &pre_ic);
                        bool pre_match = pre_ok &&
                            is_supported_ic_type(static_cast<uint8_t>(pre_ic & ST25R3916_IC_TYPE_MASK));
                        // Official Cap driver: up to 5 identity reads, 20 ms apart.
                        for (int attempt = 1; cap_power_profile_ && !pre_match && attempt < 5; ++attempt) {
                            sleep_ms(20);
                            pre_ok = read_reg(st25r_reg::IC_IDENTITY, &pre_ic);
                            pre_match = pre_ok &&
                                is_supported_ic_type(static_cast<uint8_t>(pre_ic & ST25R3916_IC_TYPE_MASK));
                        }
                        if (probe_init_enabled && (pre_match || allow_blind_init)) {
                            set_default_and_io_conf();
                        }
                        ProbeSnapshot snap;
                        const bool ok_ic = read_reg(st25r_reg::IC_IDENTITY, &snap.ic);
                        const bool ok0 = read_reg(st25r_reg::IO_CONF1, &snap.r0);
                        const bool ok1 = read_reg(st25r_reg::IO_CONF2, &snap.r1);
                        const bool ok2 = read_reg(st25r_reg::OP_CONTROL, &snap.r2);
                        snap.ok = ok_ic && ok0 && ok1 && ok2;

                        if (snap.ok) best = snap;

                        const uint8_t ic_type = static_cast<uint8_t>(snap.ic & ST25R3916_IC_TYPE_MASK);
                        if (snap.ok && is_supported_ic_type(ic_type)) {
                            int confirm_hits = 0;
                            for (int i = 0; i < 3; ++i) {
                                uint8_t confirm_ic = 0;
                                if (!read_reg(st25r_reg::IC_IDENTITY, &confirm_ic)) continue;
                                if (is_supported_ic_type(static_cast<uint8_t>(confirm_ic & ST25R3916_IC_TYPE_MASK))) {
                                    ++confirm_hits;
                                }
                            }
                            if (confirm_hits >= 3) {
                                return true;
                            }
                        }
                    }
                }
            }
            return false;
        };

        const std::vector<uint8_t> all_modes(std::begin(mode_candidates_all), std::end(mode_candidates_all));
        const std::vector<uint32_t> all_speeds(std::begin(speed_candidates_all), std::end(speed_candidates_all));
        const std::vector<bool> all_dummy(std::begin(read_dummy_candidates_all), std::end(read_dummy_candidates_all));
        opened = run_probe(mode_candidates, speed_candidates, read_dummy_candidates, false);
        if (!opened && strict_probe_profile_) {
            expanded_probe = true;
            opened = run_probe(all_modes, all_speeds, all_dummy, false);
        }
        // Last resort, only on the documented ST25R3916 chip-select (spidev0.2)
        // or when explicitly requested: re-run the probe with the blind
        // SET_DEFAULT/IO_CONF2 init, for a chip that only answers after it.
        if (!opened && probe_init_enabled &&
            (is_st25r_spidev || parse_env_int("NFC_SPI_BLIND_PROBE_INIT", 0) != 0)) {
            expanded_probe = true;
            opened = run_probe(all_modes, all_speeds, all_dummy, true);
        }

        // Debug fallback: allow bring-up on non-standard IC_ID if SPI reads are
        // at least stable enough to look like a live slave (not uniform stuck bus).
        if (!opened && parse_env_int("NFC_SPI_ACCEPT_ANY_IC", 0) != 0 && best.ok) {
            const bool looks_stuck_hi = (best.ic == 0x0F && best.r0 == 0x0F && best.r1 == 0x0F && best.r2 == 0x0F);
            const bool looks_stuck_lo = (best.ic == 0x00 && best.r0 == 0x00 && best.r1 == 0x00 && best.r2 == 0x00);
            const bool looks_uniform = (best.ic == best.r0 && best.r0 == best.r1 && best.r1 == best.r2);
            if (!looks_stuck_hi && !looks_stuck_lo && !looks_uniform) {
                opened = true;
                accepted_nonstandard_ic_ = true;
            }
        }

probe_done:
        if (!opened) {
            const bool looks_stuck_hi = (best.ic == 0x0F && best.r0 == 0x0F && best.r1 == 0x0F && best.r2 == 0x0F);
            const bool looks_stuck_lo = (best.ic == 0x00 && best.r0 == 0x00 && best.r1 == 0x00 && best.r2 == 0x00);
            const bool looks_uniform = (best.ic == best.r0 && best.r0 == best.r1 && best.r1 == best.r2);
            // The echo test clocks arbitrary bytes into the slave; on a foreign
            // chip (CC1101) those bytes are register writes/strobes. Only run it
            // on the ST25R3916 chip-select or when explicitly requested.
            const bool looks_echo =
                (is_st25r_spidev || parse_env_int("NFC_SPI_ECHO_TEST", 0) != 0)
                    ? detect_spi_echo_path() : false;
            const int rst_before = sample_rst_line_level();
            const int bss_before = sample_bss_line_level();
            const int irq_before = sample_irq_line_level();
            uint8_t first_tx[3] = { static_cast<uint8_t>(ST25R_SPI_CMD_READ_REG | (st25r_reg::IC_IDENTITY & 0x3F)), 0x00, 0x00 };
            uint8_t first_rx[3] = {0, 0, 0};
            const bool first_ok = spi_transfer(first_tx, first_rx, sizeof(first_tx));
            const int rst_after = sample_rst_line_level();
            const int bss_after = sample_bss_line_level();
            const int irq_after = sample_irq_line_level();
            if (error) {
                char buf[1400];
                std::snprintf(buf, sizeof(buf),
                    "ST25R3916 not found (IC=0x%02X IO0=0x%02X IO1=0x%02X OP=0x%02X mode=%u speed=%u dummy=%u strict=%u expanded=%u lora=%u bss_wait=%u bss_to=%d power5v=%u level=%d pwr_line=%s pi4io=%s) "
                    "GPIO[rst,bss,irq]=[%d,%d,%d]->[%d,%d,%d] firstSPI[%02X %02X %02X]->[%02X %02X %02X] first_ok=%u probe7f00=[%02X %02X] probe_ok=%u%s%s%s%s%s%s",
                    best.ic, best.r0, best.r1, best.r2,
                    static_cast<unsigned>(spi_mode_),
                    static_cast<unsigned>(spi_speed_hz_),
                    read_reg_with_dummy_ ? 1u : 0u,
                    strict_probe_profile_ ? 1u : 0u,
                    expanded_probe ? 1u : 0u,
                    lora_compat_profile_ ? 1u : 0u,
                    bss_wait_before_transfer_ ? 1u : 0u,
                    bss_xfer_ready_timeout_ms_,
                    power_gate_enabled_ ? 1u : 0u,
                    power_enable_level_,
                    power_line_target_.c_str(),
                    pi4io_status_.c_str(),
                    rst_before, bss_before, irq_before,
                    rst_after, bss_after, irq_after,
                    first_tx[0], first_tx[1], first_tx[2],
                    first_rx[0], first_rx[1], first_rx[2],
                    first_ok ? 1u : 0u,
                    static_cast<unsigned>(probe_7f00_rx0_),
                    static_cast<unsigned>(probe_7f00_rx1_),
                    probe_7f00_ok_ ? 1u : 0u,
                    (looks_stuck_hi || looks_stuck_lo || looks_uniform)
                        ? " [SPI readback is uniform/stuck; check CAP power, CS wiring, and MISO path]"
                        : "",
                    looks_echo
                        ? " [SPI RX resembles TX (echo); check MOSI/MISO routing or missing slave drive on MISO]"
                        : "",
                    bss_line_unavailable_
                        ? " [BSS GPIO unavailable; check GPIO22 ownership]"
                        : "",
                    rst_line_unavailable_
                        ? " [RST GPIO unavailable; verify GPIO26 ownership/permissions]"
                        : "",
                    gpio_busy_note_.c_str(),
                    !best.ok
                        ? " [SPI transfer failed during probe]"
                        : "");
                *error = buf;
            }
            ::close(fd_); fd_ = -1;
            return false;
        }

        if (!gpio_busy_note_.empty()) {
            // Connected, but another process owns the ST25R control lines:
            // no reset pulse is possible and both may drive the chip.
            NfcHexLog::get().log_event("SPI", gpio_busy_note_.c_str());
            std::fprintf(stderr, "[NFC][ST25R3916] WARNING:%s\n", gpio_busy_note_.c_str());
        }

        // Initialize chip
        init_chip();
        device_kind_ = DeviceKind::ST25RNFC;
        return true;
#else
        if (error) *error = "SPI not supported on this platform";
        return false;
#endif
    }

    void close()
    {
#if defined(__linux__)
        if (fd_ >= 0) {
            // Turn RF off before closing
            set_rf_field(false);
            ::close(fd_);
            fd_ = -1;
        }
        if (power_line_fd_ >= 0) {
            ::close(power_line_fd_);
            power_line_fd_ = -1;
        }
        if (rst_line_fd_ >= 0) {
            ::close(rst_line_fd_);
            rst_line_fd_ = -1;
        }
        if (bss_line_fd_ >= 0) {
            ::close(bss_line_fd_);
            bss_line_fd_ = -1;
        }
        if (irq_line_fd_ >= 0) {
            ::close(irq_line_fd_);
            irq_line_fd_ = -1;
        }
#endif
        rst_sysfs_gpio_ = -1;
        bss_sysfs_gpio_ = -1;
        irq_sysfs_gpio_ = -1;
        rst_line_unavailable_ = false;
        bss_line_unavailable_ = false;
        accepted_nonstandard_ic_ = false;
        device_kind_ = DeviceKind::Unknown;
    }

    bool is_open() const { return fd_ >= 0; }
    DeviceKind device_kind() const { return device_kind_; }
    const std::string &path() const { return spidev_path_; }
    bool accepted_nonstandard_ic() const { return accepted_nonstandard_ic_; }
    bool has_probe_7f00() const { return probe_7f00_valid_; }
    bool probe_7f00_ok() const { return probe_7f00_ok_; }
    uint8_t probe_7f00_rx0() const { return probe_7f00_rx0_; }
    uint8_t probe_7f00_rx1() const { return probe_7f00_rx1_; }

    // Scan for one ISO14443A card. Returns false if no card present or error.
    bool readCard(I2cCardInfo *out)
    {
        return select_card_iso14443a(out, false);
    }

private:
    int fd_ = -1;
    DeviceKind device_kind_ = DeviceKind::Unknown;
    std::string spidev_path_;
    uint8_t last_sak_ = 0x00;
    int power_line_fd_ = -1;
    int rst_line_fd_ = -1;
    int bss_line_fd_ = -1;
    int irq_line_fd_ = -1;
    int rst_sysfs_gpio_ = -1;
    int bss_sysfs_gpio_ = -1;
    int irq_sysfs_gpio_ = -1;
    bool rst_line_unavailable_ = false;
    bool bss_line_unavailable_ = false;
    uint8_t spi_mode_ = SPI_MODE_0;
    uint32_t spi_speed_hz_ = 1000000;
    bool read_reg_with_dummy_ = false;
    bool lora_compat_profile_ = true;
    bool strict_probe_profile_ = true;
    bool bss_wait_before_transfer_ = true;
    bool bss_manual_select_ = false;
    bool spi_no_cs_enabled_ = false;
    bool power_gate_enabled_ = false;
    int power_enable_level_ = -1;
    std::string power_line_target_ = "unset";
    bool accepted_nonstandard_ic_ = false;
    bool probe_7f00_valid_ = false;
    bool probe_7f00_ok_ = false;
    uint8_t probe_7f00_rx0_ = 0x00;
    uint8_t probe_7f00_rx1_ = 0x00;
    int bss_active_level_ = 0;
    int bss_inactive_level_ = 1;
    int bss_select_settle_us_ = 0;
    int bss_release_settle_us_ = 0;
    int bss_ready_level_ = 0;
    int bss_xfer_ready_timeout_ms_ = 25;
    std::string pi4io_status_ = "not-checked";
    int log_quiet_depth_ = 0;
    bool cap_power_profile_ = false;
    std::string gpio_busy_note_;  // e.g. " [GPIO26 (RST) busy: held by 'applaunch-nfc-5v' (APPLaunch?)]"

    // Listener / passive-target state
    bool listener_active_ = false;
    enum class ListenerState {
        Off,
        PowerOff,
        Idle,
        ReadyA,
        ReadyAx,
        ActiveA,
        ActiveAx,
    } listener_state_ = ListenerState::Off;
    uint8_t listener_br_detected_ = 0xFF;
    bool listener_keep_auto_collision_ = false;

    static void sleep_ms(int ms)
    {
        std::this_thread::sleep_for(std::chrono::milliseconds(ms));
    }

    // ISO14443A CRC (CRC_A) used by MIFARE commands.
    static uint16_t crc_a(const uint8_t *data, size_t len)
    {
        uint16_t crc = 0x6363;
        for (size_t i = 0; i < len; ++i) {
            uint8_t c = static_cast<uint8_t>(data[i] ^ (crc & 0x00FF));
            c ^= static_cast<uint8_t>(c << 4);
            crc = static_cast<uint16_t>((crc >> 8) ^
                                        (static_cast<uint16_t>(c) << 8) ^
                                        (static_cast<uint16_t>(c) << 3) ^
                                        (static_cast<uint16_t>(c) >> 4));
        }
        return crc;
    }

    // Select one ISO14443A card and optionally keep RF field on for follow-up
    // operations (e.g. Gen1A backdoor + dump).
    bool select_card_iso14443a(I2cCardInfo *out, bool keep_rf_on)
    {
#if defined(__linux__)
        if (!out || fd_ < 0) return false;
        out->valid = false;

        // Clear IRQ flags
        direct_cmd(st25r_cmd::CLEAR);

        // Set up for ISO14443A initiator at 106 kbps.
        write_reg(st25r_reg::MODE, 0x08);       // om_iso14443a (matches proven I2C flow)
        write_reg(st25r_reg::BIT_RATE, 0x00);   // 106 kbps TX/RX
        write_reg(st25r_reg::ISO14443A_NFC, 0x00); // antcl off for short-frame wakeup
        write_reg(st25r_reg::RX_CONF1, 0x08);
        write_reg(st25r_reg::RX_CONF2, 0x2D);
        write_reg(st25r_reg::RX_CONF3, 0xD8);
        write_reg(st25r_reg::RX_CONF4, 0x22);

        set_rf_field(true);
        sleep_ms(6);

        uint8_t atqa[2] = {0, 0};
        if (!send_reqa(atqa)) {
            set_rf_field(false);
            return false;
        }

        uint8_t uid[10] = {0};
        uint8_t uid_len = 0;
        if (!anti_collision_loop(uid, &uid_len)) {
            set_rf_field(false);
            return false;
        }

        const uint8_t sak = last_sak_;

        std::string uid_str;
        for (uint8_t i = 0; i < uid_len; ++i) {
            if (i > 0) uid_str += ':';
            char hex[3];
            std::snprintf(hex, sizeof(hex), "%02X", uid[i]);
            uid_str += hex;
        }

        char atqa_str[5];
        std::snprintf(atqa_str, sizeof(atqa_str), "%02X%02X", atqa[0], atqa[1]);
        char sak_str[3];
        std::snprintf(sak_str, sizeof(sak_str), "%02X", sak);

        out->uid      = uid_str;
        out->atqa_hex = std::string(atqa_str);
        out->sak_hex  = std::string(sak_str);
        out->protocol = identify_protocol(atqa, sak);
        out->detail   = std::string("M5 NFC CAP ") + spidev_path_ +
                        " ATQA:" + atqa_str + " SAK:" + sak_str;
        out->valid    = true;

        if (!keep_rf_on) set_rf_field(false);
        return true;
#else
        (void)out;
        (void)keep_rf_on;
        return false;
#endif
    }

#if defined(__linux__)
    static bool is_supported_ic_type(uint8_t ic_type)
    {
        return ic_type == ST25R3916_IC_TYPE_VALUE || ic_type == ST25R3916B_IC_TYPE_VALUE;
    }

    static int parse_env_int(const char *name, int fallback, int base = 10)
    {
        const char *value = std::getenv(name);
        if (!value || !*value) return fallback;
        char *end = nullptr;
        const long parsed = std::strtol(value, &end, base);
        if (end == value || (end && *end != '\0')) return fallback;
        return static_cast<int>(parsed);
    }

    static bool gpio_open_output_line(const char *chip_path, int offset, int value, int *line_fd)
    {
        if (!chip_path || !line_fd) return false;
        const int chip_fd = ::open(chip_path, O_RDONLY);
        if (chip_fd < 0) return false;

        struct gpiohandle_request req;
        std::memset(&req, 0, sizeof(req));
        req.lines = 1;
        req.lineoffsets[0] = static_cast<uint32_t>(offset);
        req.flags = GPIOHANDLE_REQUEST_OUTPUT;
        req.default_values[0] = static_cast<uint8_t>(value ? 1 : 0);
        std::snprintf(req.consumer_label, sizeof(req.consumer_label), "applaunch-nfc-5v");

        const bool ok = (::ioctl(chip_fd, GPIO_GET_LINEHANDLE_IOCTL, &req) == 0);
        ::close(chip_fd);
        if (!ok) return false;
        *line_fd = req.fd;
        return true;
    }

    static bool gpio_line_name_matches(const char *name)
    {
        static const char *candidates[] = {
            "G5_HAT_5VOUT_EN", "HAT_5VOUT_EN", "GPIO5_HAT_5VOUT_EN",
        };
        if (!name || !*name) return false;
        for (size_t i = 0; i < sizeof(candidates) / sizeof(candidates[0]); ++i) {
            if (std::strcmp(name, candidates[i]) == 0) return true;
        }
        return false;
    }

    static bool gpio_find_named_line(char *chip_path, size_t chip_path_size, int *offset)
    {
        if (!chip_path || chip_path_size == 0 || !offset) return false;
        for (int chip_index = 0; chip_index < 8; ++chip_index) {
            char path[64];
            std::snprintf(path, sizeof(path), "/dev/gpiochip%d", chip_index);
            const int chip_fd = ::open(path, O_RDONLY);
            if (chip_fd < 0) continue;

            struct gpiochip_info chip_info;
            std::memset(&chip_info, 0, sizeof(chip_info));
            if (::ioctl(chip_fd, GPIO_GET_CHIPINFO_IOCTL, &chip_info) < 0) {
                ::close(chip_fd);
                continue;
            }

            for (int line = 0; line < static_cast<int>(chip_info.lines); ++line) {
                struct gpioline_info line_info;
                std::memset(&line_info, 0, sizeof(line_info));
                line_info.line_offset = static_cast<uint32_t>(line);
                if (::ioctl(chip_fd, GPIO_GET_LINEINFO_IOCTL, &line_info) < 0) continue;
                if (gpio_line_name_matches(line_info.name) || gpio_line_name_matches(line_info.consumer)) {
                    std::snprintf(chip_path, chip_path_size, "%s", path);
                    *offset = line;
                    ::close(chip_fd);
                    return true;
                }
            }
            ::close(chip_fd);
        }
        return false;
    }

    // Who holds a GPIO line? Returns the consumer label ("" if free/unknown).
    static std::string gpio_line_consumer(const char *chip_path, int offset)
    {
        if (!chip_path || offset < 0) return {};
        const int chip_fd = ::open(chip_path, O_RDONLY);
        if (chip_fd < 0) return {};
        struct gpioline_info info;
        std::memset(&info, 0, sizeof(info));
        info.line_offset = static_cast<uint32_t>(offset);
        std::string out;
        if (::ioctl(chip_fd, GPIO_GET_LINEINFO_IOCTL, &info) == 0 &&
            (info.flags & GPIOLINE_FLAG_KERNEL)) {
            out = info.consumer[0] ? info.consumer : "kernel";
        }
        ::close(chip_fd);
        return out;
    }

    // Record that a control line could not be requested and by whom it is held.
    // The upstream APPLaunch NFC page requests the same lines with the
    // "applaunch-nfc-*" labels and keeps them while the launcher runs.
    void note_busy_line(const char *role, const char *chip_path, int offset)
    {
        const std::string owner = gpio_line_consumer(chip_path, offset);
        if (owner.empty()) return;
        char buf[160];
        std::snprintf(buf, sizeof(buf), " [GPIO%d (%s) busy: held by '%s'%s]",
                      offset, role, owner.c_str(),
                      owner.rfind("applaunch-nfc", 0) == 0
                          ? " - APPLaunch NFC code keeps it; close/restart APPLaunch's NFC page"
                          : "");
        gpio_busy_note_ += buf;
    }

    static bool gpio_open_input_line(const char *chip_path, int offset, int *line_fd)
    {
        if (!chip_path || !line_fd) return false;
        const int chip_fd = ::open(chip_path, O_RDONLY);
        if (chip_fd < 0) return false;

        struct gpiohandle_request req;
        std::memset(&req, 0, sizeof(req));
        req.lines = 1;
        req.lineoffsets[0] = static_cast<uint32_t>(offset);
        req.flags = GPIOHANDLE_REQUEST_INPUT;
        std::snprintf(req.consumer_label, sizeof(req.consumer_label), "applaunch-nfc-in");

        const bool ok = (::ioctl(chip_fd, GPIO_GET_LINEHANDLE_IOCTL, &req) == 0);
        ::close(chip_fd);
        if (!ok) return false;
        *line_fd = req.fd;
        return true;
    }

    static bool gpio_get_input_line_value(int line_fd, int *value)
    {
        if (line_fd < 0 || !value) return false;
        struct gpiohandle_data data;
        std::memset(&data, 0, sizeof(data));
        if (::ioctl(line_fd, GPIOHANDLE_GET_LINE_VALUES_IOCTL, &data) < 0) return false;
        *value = data.values[0] ? 1 : 0;
        return true;
    }

    static bool gpio_set_output_line_value(int line_fd, int value)
    {
        if (line_fd < 0) return false;
        struct gpiohandle_data data;
        std::memset(&data, 0, sizeof(data));
        data.values[0] = static_cast<uint8_t>(value ? 1 : 0);
        return (::ioctl(line_fd, GPIOHANDLE_SET_LINE_VALUES_IOCTL, &data) == 0);
    }

    static int write_text_file(const char *path, const char *value)
    {
        const int fd = ::open(path, O_WRONLY);
        if (fd < 0) return -1;
        const ssize_t n = ::write(fd, value, std::strlen(value));
        ::close(fd);
        return n < 0 ? -1 : 0;
    }

    static bool gpio_export_if_needed(int gpio)
    {
        char path[64];
        std::snprintf(path, sizeof(path), "/sys/class/gpio/gpio%d/value", gpio);
        if (::access(path, F_OK) == 0) return true;

        char gpio_str[16];
        std::snprintf(gpio_str, sizeof(gpio_str), "%d", gpio);
        if (write_text_file("/sys/class/gpio/export", gpio_str) < 0 && errno != EBUSY) {
            return false;
        }
        sleep_ms(50);
        return true;
    }

    static bool gpio_set_output_value_sysfs(int gpio, int value)
    {
        if (!gpio_export_if_needed(gpio)) return false;

        char direction_path[64];
        std::snprintf(direction_path, sizeof(direction_path), "/sys/class/gpio/gpio%d/direction", gpio);
        if (value) {
            if (write_text_file(direction_path, "high") == 0) return true;
        } else {
            if (write_text_file(direction_path, "low") == 0) return true;
        }

        if (write_text_file(direction_path, "out") < 0) return false;
        char value_path[64];
        std::snprintf(value_path, sizeof(value_path), "/sys/class/gpio/gpio%d/value", gpio);
        return write_text_file(value_path, value ? "1" : "0") == 0;
    }

    static bool gpio_prepare_input_sysfs(int gpio)
    {
        if (!gpio_export_if_needed(gpio)) return false;
        char direction_path[64];
        std::snprintf(direction_path, sizeof(direction_path), "/sys/class/gpio/gpio%d/direction", gpio);
        return write_text_file(direction_path, "in") == 0;
    }

    static bool gpio_get_input_value_sysfs(int gpio, int *value)
    {
        if (gpio < 0 || !value) return false;
        char value_path[64];
        std::snprintf(value_path, sizeof(value_path), "/sys/class/gpio/gpio%d/value", gpio);
        const int fd = ::open(value_path, O_RDONLY);
        if (fd < 0) return false;
        char ch = 0;
        const ssize_t n = ::read(fd, &ch, 1);
        ::close(fd);
        if (n != 1) return false;
        *value = (ch == '0') ? 0 : 1;
        return true;
    }

    static bool i2c_write_reg(int fd, uint8_t reg, uint8_t value)
    {
        const uint8_t buf[2] = {reg, value};
        return ::write(fd, buf, sizeof(buf)) == static_cast<ssize_t>(sizeof(buf));
    }

    static std::string try_init_pi4io_power_gate()
    {
#if NFC_SPI_HAS_I2CDEV
        if (parse_env_int("NFC_SPI_PI4IO_ENABLE", 1) == 0) return "disabled";
        const int bus = parse_env_int("NFC_SPI_PI4IO_BUS", 1);
        const int addr = parse_env_int("NFC_SPI_PI4IO_ADDR", 0x43, 0);

        char dev_path[64];
        std::snprintf(dev_path, sizeof(dev_path), "/dev/i2c-%d", bus);
        const int fd = ::open(dev_path, O_RDWR);
        if (fd < 0) return "open-failed";

        if (::ioctl(fd, I2C_SLAVE, addr) < 0) {
            ::close(fd);
            return "select-failed";
        }

        const uint8_t probe = 0x00;
        if (::write(fd, &probe, 1) != 1) {
            ::close(fd);
            return "probe-failed";
        }

        // PI4IO defaults used by LoRa page: set P0 output high.
        (void)i2c_write_reg(fd, 0x02, 0x00);
        (void)i2c_write_reg(fd, 0x01, 0x01);
        (void)i2c_write_reg(fd, 0x03, 0xFE);
        ::close(fd);
        return "ok";
#endif
        return "i2cdev-unavailable";
    }

    bool set_5vout_level(int enable_value)
    {
        const char *chip_env = std::getenv("NFC_SPI_POWER_CHIP");
        const char *offset_env = std::getenv("NFC_SPI_POWER_OFFSET");
        char chip_path[64] = "/dev/gpiochip0";
        int offset = 5;
        bool used_named_line = false;
        if (chip_env && *chip_env) {
            std::snprintf(chip_path, sizeof(chip_path), "%s", chip_env);
            offset = parse_env_int("NFC_SPI_POWER_OFFSET", 5);
        } else if (offset_env && *offset_env) {
            offset = parse_env_int("NFC_SPI_POWER_OFFSET", 5);
        } else {
            int detected_offset = 5;
            char detected_chip[64] = "/dev/gpiochip0";
            if (gpio_find_named_line(detected_chip, sizeof(detected_chip), &detected_offset)) {
                std::snprintf(chip_path, sizeof(chip_path), "%s", detected_chip);
                offset = detected_offset;
                used_named_line = true;
            }
        }
        {
            char buf[96];
            std::snprintf(buf, sizeof(buf), "%s:%d%s", chip_path, offset, used_named_line ? "(named)" : "");
            power_line_target_ = buf;
        }
        if (power_line_fd_ < 0) {
            if (gpio_open_output_line(chip_path, offset, enable_value, &power_line_fd_)) {
                power_enable_level_ = enable_value;
                sleep_ms(50);
                return true;
            }
        } else {
            if (gpio_set_output_line_value(power_line_fd_, enable_value)) {
                power_enable_level_ = enable_value;
                sleep_ms(50);
                return true;
            }
        }

        const int gpio = parse_env_int("NFC_SPI_POWER_GPIO", -1);
        if (gpio >= 0) {
            if (!gpio_set_output_value_sysfs(gpio, enable_value)) return false;
            power_enable_level_ = enable_value;
            {
                char buf[64];
                std::snprintf(buf, sizeof(buf), "sysfs:%d", gpio);
                power_line_target_ = buf;
            }
            sleep_ms(50);
            return true;
        }
        power_line_target_ += "(set-failed)";
        return false;
    }

    bool enable_5vout_before_spi_power_gate(bool invert_polarity)
    {
        if (parse_env_int("NFC_SPI_5VOUT_ENABLE", 1) == 0) return true;
        int active_low = parse_env_int("NFC_SPI_5VOUT_ACTIVE_LOW", 1);
        if (invert_polarity) active_low = active_low ? 0 : 1;
        const int enable_value = active_low ? 0 : 1;
        return set_5vout_level(enable_value);
    }

    void configure_st25r_control_lines(bool pulse_reset)
    {
        // Cap CC1101: there is no ST25R reset line and GPIO26 is POWER_EN.
        // Never pulse it (this is also called by the listener auto-recover).
        if (cap_power_profile_) return;
        // RST/BSS/IRQ GPIOs belong to the ST25R3916 on spidev0.2. Grabbing them
        // while opening another spidev (e.g. a CC1101 on the same CAP) can
        // fight with that chip's own lines, so only do it there by default.
        const bool ctrl_default = (spidev_path_.find("spidev0.2") != std::string::npos);
        if (parse_env_int("NFC_SPI_CTRL_ENABLE", ctrl_default ? 1 : 0) == 0) return;

        const char *chip_env = std::getenv("NFC_SPI_CTRL_CHIP");
        char chip_path[64] = "/dev/gpiochip0";
        if (chip_env && *chip_env) std::snprintf(chip_path, sizeof(chip_path), "%s", chip_env);

        // CardputerZero top pins: G26->RST, G22->BSS (env overrides supported).
        const int rst_offset = parse_env_int("NFC_SPI_RST_OFFSET", 26);
        const int bss_offset = parse_env_int("NFC_SPI_BSS_OFFSET", 22);
        const int irq_offset = parse_env_int("NFC_SPI_IRQ_OFFSET", 23);
        const int irq_input = parse_env_int("NFC_SPI_IRQ_INPUT", 1);
        const int bss_input = parse_env_int("NFC_SPI_BSS_INPUT", 0);
        const int rst_active_level = parse_env_int("NFC_SPI_RST_ACTIVE_LEVEL", 0);
        const int bss_level = parse_env_int("NFC_SPI_BSS_LEVEL", 0);
        const int bss_active_level = bss_level ? 1 : 0;
        const int bss_inactive_level = parse_env_int("NFC_SPI_BSS_INACTIVE_LEVEL", bss_active_level ? 0 : 1) ? 1 : 0;
        const bool prefer_hw_cs = (spidev_path_.find("/dev/spidev0.2") != std::string::npos);

        bss_active_level_ = bss_active_level;
        bss_inactive_level_ = bss_inactive_level;
        bss_select_settle_us_ = parse_env_int("NFC_SPI_BSS_SELECT_SETTLE_US", 0);
        bss_release_settle_us_ = parse_env_int("NFC_SPI_BSS_RELEASE_SETTLE_US", 0);
        bss_manual_select_ = (!bss_input) &&
            (parse_env_int("NFC_SPI_BSS_MANUAL_SELECT", prefer_hw_cs ? 0 : 1) != 0);

        if (irq_input && irq_line_fd_ < 0) {
            if (!gpio_open_input_line(chip_path, irq_offset, &irq_line_fd_)) {
                note_busy_line("IRQ", chip_path, irq_offset);
                const int irq_gpio = parse_env_int("NFC_SPI_IRQ_GPIO", irq_offset);
                if (irq_gpio >= 0 && gpio_prepare_input_sysfs(irq_gpio)) {
                    irq_sysfs_gpio_ = irq_gpio;
                }
            } else {
                irq_sysfs_gpio_ = -1;
            }
        }

        if (bss_input) {
            if (bss_line_fd_ < 0) {
                if (!gpio_open_input_line(chip_path, bss_offset, &bss_line_fd_)) {
                    bss_line_unavailable_ = true;
                    const int bss_gpio = parse_env_int("NFC_SPI_BSS_GPIO", bss_offset);
                    if (bss_gpio >= 0 && gpio_prepare_input_sysfs(bss_gpio)) {
                        bss_line_unavailable_ = false;
                        bss_sysfs_gpio_ = bss_gpio;
                    }
                } else {
                    bss_line_unavailable_ = false;
                    bss_sysfs_gpio_ = -1;
                }
            }
            if (bss_line_fd_ >= 0) {
                const int ready_level = parse_env_int("NFC_SPI_BSS_READY_LEVEL", 0);
                const int ready_timeout_ms = parse_env_int("NFC_SPI_BSS_READY_TIMEOUT_MS", lora_compat_profile_ ? 20 : 0);
                bss_ready_level_ = ready_level;
                if (bss_xfer_ready_timeout_ms_ <= 0 && ready_timeout_ms > 0) {
                    bss_xfer_ready_timeout_ms_ = ready_timeout_ms;
                }
                if (ready_timeout_ms > 0) {
                    for (int i = 0; i < ready_timeout_ms; ++i) {
                        int v = -1;
                        if (!gpio_get_input_line_value(bss_line_fd_, &v)) break;
                        if (v == ready_level) break;
                        sleep_ms(1);
                    }
                }
            }
        } else if (bss_manual_select_) {
            if (bss_line_fd_ < 0) {
                if (!gpio_open_output_line(chip_path, bss_offset, bss_inactive_level_, &bss_line_fd_)) {
                    bss_line_unavailable_ = true;
                }
            } else {
                (void)gpio_set_output_line_value(bss_line_fd_, bss_inactive_level_);
                bss_line_unavailable_ = false;
            }
            bss_sysfs_gpio_ = -1;
        } else {
            // Kernel-managed chip select (spidev0.2 -> "spi0 CS2" on its own
            // gpiochip): the BSS GPIO is not needed. Do not touch it; on the
            // CardputerZero GPIO22 is the display backlight ("backing").
            bss_sysfs_gpio_ = -1;
        }

        // If BSS line is unavailable, fall back to hardware CS instead of failing transfers.
        if (bss_manual_select_ && bss_line_fd_ < 0 && bss_sysfs_gpio_ < 0) {
            bss_manual_select_ = false;
        }

        if (rst_line_fd_ < 0) {
            if (!gpio_open_output_line(chip_path, rst_offset, rst_active_level, &rst_line_fd_)) {
                rst_line_unavailable_ = true;
                note_busy_line("RST", chip_path, rst_offset);
                const int rst_gpio = parse_env_int("NFC_SPI_RST_GPIO", -1);
                const int bss_gpio = parse_env_int("NFC_SPI_BSS_GPIO", -1);
                if (bss_gpio >= 0) {
                    (void)gpio_set_output_value_sysfs(bss_gpio, bss_inactive_level_);
                    bss_sysfs_gpio_ = bss_gpio;
                }
                if (rst_gpio >= 0) {
                    rst_sysfs_gpio_ = rst_gpio;
                    (void)gpio_set_output_value_sysfs(rst_gpio, rst_active_level);
                    if (pulse_reset) {
                        sleep_ms(5);
                        (void)gpio_set_output_value_sysfs(rst_gpio, rst_active_level ? 0 : 1);
                        sleep_ms(20);
                    }
                    rst_line_unavailable_ = false;
                }
                return;
            }
        }

        rst_line_unavailable_ = false;
        (void)gpio_set_output_line_value(rst_line_fd_, rst_active_level);
        rst_sysfs_gpio_ = -1;
        if (pulse_reset) {
            sleep_ms(5);
            (void)gpio_set_output_line_value(rst_line_fd_, rst_active_level ? 0 : 1);
            sleep_ms(20);
        }
    }

    // SET_DEFAULT followed by the IO configuration. On the Cap CC1101 this
    // mirrors the official driver: ST errata test-access frame right after
    // SET_DEFAULT, IO_CONF1=0x07 and IO_CONF2=0x3C (both MISO pull-downs,
    // needed for stable direction switching on the level-translated bus).
    void set_default_and_io_conf()
    {
        direct_cmd(st25r_cmd::SET_DEFAULT);
        if (cap_power_profile_) {
            uint8_t tx[3] = {0xFC, 0x04, 0x10};   // TEST_ACCESS errata frame
            uint8_t rx[3] = {0, 0, 0};
            (void)spi_transfer(tx, rx, sizeof(tx));
            sleep_ms(2);
            write_reg(st25r_reg::IO_CONF1, 0x07);
            write_reg(st25r_reg::IO_CONF2, 0x3C);
        } else {
            sleep_ms(2);
            write_reg(st25r_reg::IO_CONF2, 0x04);
        }
    }

    static int read_led_brightness(const char *name)
    {
        char path[128];
        std::snprintf(path, sizeof(path), "/sys/class/leds/%s/brightness", name);
        const int fd = ::open(path, O_RDONLY);
        if (fd < 0) return -1;
        char buf[16] = {0};
        const ssize_t n = ::read(fd, buf, sizeof(buf) - 1);
        ::close(fd);
        if (n <= 0) return -1;
        return std::atoi(buf);
    }

    static bool write_led_brightness(const char *name, int value)
    {
        char path[128];
        std::snprintf(path, sizeof(path), "/sys/class/leds/%s/brightness", name);
        return write_text_file(path, value ? "1" : "0") == 0;
    }

    // Official Cap CC1101 power-up (CardputerZero/Cap-CC1101-NFC):
    //  1. ext_usb_gpio_fun = 0  -> HAT P0/P1 routed to GPIO26/GPIO23 (not USB)
    //  2. GPIO26 POWER_EN high  -> Cap 3.3 V rail (shared with LCD SPI bus);
    //     it is never driven low, and releasing the line keeps the level
    //  3. ext_5v_out = 1        -> Cap analog 5 V
    //  4. settle before the first SPI access
    void prepare_cap_power()
    {
        const char *chip = "/dev/gpiochip0";
        const int power_gpio = parse_env_int("NFC_SPI_CAP_POWER_GPIO", 26);
        const int irq_gpio = parse_env_int("NFC_SPI_IRQ_OFFSET", 23);

        const int usb_fun_before = read_led_brightness("ext_usb_gpio_fun");
        if (usb_fun_before > 0) (void)write_led_brightness("ext_usb_gpio_fun", 0);
        const int usb_fun = read_led_brightness("ext_usb_gpio_fun");

        // pinctrl works even if another process holds the line request.
        char cmd[64];
        std::snprintf(cmd, sizeof(cmd), "pinctrl set %d op dh >/dev/null 2>&1", power_gpio);
        (void)std::system(cmd);
        if (power_line_fd_ < 0) {
            if (!gpio_open_output_line(chip, power_gpio, 1, &power_line_fd_)) {
                note_busy_line("POWER_EN", chip, power_gpio);
            }
        } else {
            (void)gpio_set_output_line_value(power_line_fd_, 1);
        }
        power_enable_level_ = 1;

        const int ext5v_before = read_led_brightness("ext_5v_out");
        if (ext5v_before == 0) (void)write_led_brightness("ext_5v_out", 1);
        const int ext5v = read_led_brightness("ext_5v_out");

        if (irq_line_fd_ < 0 && !gpio_open_input_line(chip, irq_gpio, &irq_line_fd_)) {
            note_busy_line("IRQ", chip, irq_gpio);
        }

        power_gate_enabled_ = (ext5v > 0);
        char buf[96];
        std::snprintf(buf, sizeof(buf), "cap:gpio%d=1%s", power_gpio,
                      power_line_fd_ >= 0 ? "" : "(pinctrl)");
        power_line_target_ = buf;
        std::snprintf(buf, sizeof(buf), "usb_fun=%d->%d,ext5v=%d->%d",
                      usb_fun_before, usb_fun, ext5v_before, ext5v);
        pi4io_status_ = buf;   // reported in the "not found" diagnostics
        NfcHexLog::get().log_event("SPI", (std::string("Cap power: ") + power_line_target_ +
                                           " " + pi4io_status_).c_str());

        // Official driver waits 100 ms after power enable + 50 ms before probe.
        sleep_ms(150);
    }

    void prepare_spi_hat_power_gate()
    {
        // Keep ST25R in reset and force bus-select lines before enabling rails,
        // then release reset after power is stable.
        configure_st25r_control_lines(false);
        power_gate_enabled_ = enable_5vout_before_spi_power_gate(false);
        pi4io_status_ = try_init_pi4io_power_gate();
        if (pi4io_status_ != "ok" && parse_env_int("NFC_SPI_5VOUT_AUTO_FLIP", 0) != 0) {
            if (enable_5vout_before_spi_power_gate(true)) {
                sleep_ms(20);
                const std::string flipped_status = try_init_pi4io_power_gate();
                if (flipped_status == "ok") {
                    pi4io_status_ = "ok(auto-flip)";
                    power_gate_enabled_ = true;
                } else {
                    // Keep deterministic behavior: if flipped polarity did not help,
                    // restore the original polarity before continuing probe.
                    power_gate_enabled_ = enable_5vout_before_spi_power_gate(false);
                }
            }
        }
        sleep_ms(10);
        configure_st25r_control_lines(true);
    }

    // RAII guard: while alive, raw SPI frames are not written to NfcHexLog.
    // Used by register polling loops, which otherwise emit thousands of log
    // lines per second (each one an fopen/fclose on the SD card).
    struct QuietLog {
        explicit QuietLog(NfcSpiDevice &d) : dev(d) { ++dev.log_quiet_depth_; }
        ~QuietLog() { --dev.log_quiet_depth_; }
        QuietLog(const QuietLog &) = delete;
        QuietLog &operator=(const QuietLog &) = delete;
        NfcSpiDevice &dev;
    };

    bool spi_transfer(const uint8_t *tx, uint8_t *rx, size_t len)
    {
        if (fd_ < 0 || !tx || !rx || len == 0) return false;
        if (!wait_bss_ready_before_transfer()) {
            NfcHexLog::get().log_event("SPI", "transfer skipped: BSS not ready");
            return false;
        }

        bool bss_selected = false;
        auto release_bss = [&]() {
            if (!bss_selected) return;
            if (!set_bss_line_level(bss_inactive_level_)) {
                NfcHexLog::get().log_event("SPI", "BSS release failed");
            }
            bss_selected = false;
            if (bss_release_settle_us_ > 0) {
                std::this_thread::sleep_for(std::chrono::microseconds(bss_release_settle_us_));
            }
        };

        if (bss_manual_select_) {
            if (!set_bss_line_level(bss_active_level_)) {
                NfcHexLog::get().log_event("SPI", "transfer skipped: BSS assert failed");
                return false;
            }
            bss_selected = true;
            if (bss_select_settle_us_ > 0) {
                std::this_thread::sleep_for(std::chrono::microseconds(bss_select_settle_us_));
            }
        }

        struct spi_ioc_transfer tr{};
        tr.tx_buf = (unsigned long)tx;
        tr.rx_buf = (unsigned long)rx;
        tr.len    = static_cast<uint32_t>(len);
        tr.speed_hz = spi_speed_hz_;
        tr.bits_per_word = 8;
        tr.delay_usecs = 0;
        const bool ok = (::ioctl(fd_, SPI_IOC_MESSAGE(1), &tr) >= 0);
        release_bss();
        if (log_quiet_depth_ > 0) return ok;
        if (ok) {
            NfcHexLog::get().log_tx("SPI", tx, len);
            NfcHexLog::get().log_rx("SPI", rx, len);
        } else {
            NfcHexLog::get().log_tx("SPI", tx, len);
            NfcHexLog::get().log_event("SPI", "transfer ioctl failed");
        }
        return ok;
    }

    int sample_rst_line_level() const
    {
        int value = -1;
        if (rst_line_fd_ >= 0 && gpio_get_input_line_value(rst_line_fd_, &value)) return value;
        if (gpio_get_input_value_sysfs(rst_sysfs_gpio_, &value)) return value;
        return -1;
    }

    int sample_bss_line_level() const
    {
        int value = -1;
        if (bss_line_fd_ >= 0 && gpio_get_input_line_value(bss_line_fd_, &value)) return value;
        if (gpio_get_input_value_sysfs(bss_sysfs_gpio_, &value)) return value;
        return -1;
    }

    int sample_irq_line_level() const
    {
        int value = -1;
        if (irq_line_fd_ >= 0 && gpio_get_input_line_value(irq_line_fd_, &value)) return value;
        if (gpio_get_input_value_sysfs(irq_sysfs_gpio_, &value)) return value;
        return -1;
    }

    bool wait_bss_ready_before_transfer()
    {
        if (!bss_wait_before_transfer_) return true;
        if (bss_xfer_ready_timeout_ms_ <= 0) return true;

        auto read_bss_level = [this](int *value) {
            if (!value) return false;
            if (bss_line_fd_ >= 0 && gpio_get_input_line_value(bss_line_fd_, value)) return true;
            if (gpio_get_input_value_sysfs(bss_sysfs_gpio_, value)) return true;
            return false;
        };

        int value = -1;
        if (!read_bss_level(&value)) return true;
        if (value == bss_ready_level_) return true;

        const auto deadline = std::chrono::steady_clock::now() +
                              std::chrono::milliseconds(bss_xfer_ready_timeout_ms_);
        while (std::chrono::steady_clock::now() < deadline) {
            sleep_ms(1);
            if (!read_bss_level(&value)) return true;
            if (value == bss_ready_level_) return true;
        }
        return false;
    }

    bool set_bss_line_level(int level)
    {
        const int value = level ? 1 : 0;
        if (bss_line_fd_ >= 0) return gpio_set_output_line_value(bss_line_fd_, value);
        if (bss_sysfs_gpio_ >= 0) return gpio_set_output_value_sysfs(bss_sysfs_gpio_, value);
        return false;
    }

    bool detect_spi_echo_path()
    {
        const std::array<std::array<uint8_t, 8>, 3> patterns = {{
            {{0xA5, 0x5A, 0x3C, 0xC3, 0xF0, 0x0F, 0x96, 0x69}},
            {{0x11, 0x22, 0x44, 0x88, 0x77, 0xEE, 0x33, 0xCC}},
            {{0x00, 0xFF, 0x12, 0xED, 0x34, 0xCB, 0x56, 0xA9}},
        }};
        int echo_hits = 0;
        for (const auto &txp : patterns) {
            std::array<uint8_t, 8> rxp{};
            if (!spi_transfer(txp.data(), rxp.data(), txp.size())) continue;
            int eq = 0;
            for (size_t i = 0; i < txp.size(); ++i) {
                if (txp[i] == rxp[i]) ++eq;
            }
            if (eq >= 6) ++echo_hits;
        }
        return echo_hits >= 2;
    }

    bool write_reg(uint8_t addr, uint8_t value)
    {
        uint8_t tx[2] = { static_cast<uint8_t>(ST25R_SPI_CMD_WRITE_REG | (addr & 0x3F)), value };
        uint8_t rx[2] = {0, 0};
        return spi_transfer(tx, rx, 2);
    }

    bool read_reg(uint8_t addr, uint8_t *value)
    {
        if (read_reg_with_dummy_) {
            uint8_t tx[3] = { static_cast<uint8_t>(ST25R_SPI_CMD_READ_REG | (addr & 0x3F)), 0x00, 0x00 };
            uint8_t rx[3] = {0, 0, 0};
            if (!spi_transfer(tx, rx, 3)) return false;
            if (value) *value = rx[2];
            return true;
        }

        uint8_t tx[2] = { static_cast<uint8_t>(ST25R_SPI_CMD_READ_REG | (addr & 0x3F)), 0x00 };
        uint8_t rx[2] = {0, 0};
        if (!spi_transfer(tx, rx, 2)) return false;
        if (value) *value = rx[1];
        return true;
    }

    bool modify_reg_bits(uint8_t reg, uint8_t set_mask, uint8_t clear_mask)
    {
        uint8_t value = 0;
        if (!read_reg(reg, &value)) return false;
        value = static_cast<uint8_t>((value | set_mask) & static_cast<uint8_t>(~clear_mask));
        return write_reg(reg, value);
    }

    bool direct_cmd(uint8_t cmd)
    {
        uint8_t tx[1] = { static_cast<uint8_t>(ST25R_SPI_CMD_DIRECT | (cmd & 0x3F)) };
        uint8_t rx[1] = {0};
        return spi_transfer(tx, rx, 1);
    }

    // Space-B access: [0xFB, reg&0x3F, value]
    bool write_spaceb(uint8_t reg, uint8_t value)
    {
        uint8_t tx[3] = {0xFB, static_cast<uint8_t>(reg & 0x3F), value};
        uint8_t rx[3] = {0, 0, 0};
        return spi_transfer(tx, rx, 3);
    }

    bool set_rf_field(bool enabled)
    {
        // ST25R3916 controls the RF field through OP_CONTROL; there is no
        // RF_TRANSMITTER_ON/OFF direct command in the Flipper/ST command table.
        return write_reg(st25r_reg::OP_CONTROL, enabled ? 0xC8 : 0x80);
    }

    bool write_fifo(const uint8_t *data, size_t len)
    {
        if (len == 0 || len > 96) return false;
        std::vector<uint8_t> tx(len + 1);
        std::vector<uint8_t> rx(len + 1);
        tx[0] = ST25R_SPI_CMD_FIFO_WRITE;
        std::memcpy(tx.data() + 1, data, len);
        return spi_transfer(tx.data(), rx.data(), len + 1);
    }

    bool read_fifo(uint8_t *data, size_t max_len, size_t *got_len)
    {
        // First check how many bytes are in FIFO
        uint8_t fs1 = 0, fs2 = 0;
        read_reg(st25r_reg::FIFO_STATUS1, &fs1);
        read_reg(st25r_reg::FIFO_STATUS2, &fs2);
        // FIFO_STATUS1[7:0] = fifo_b (number of complete bytes)
        // FIFO_STATUS2[2:0] = fifo_lb (number of bits in last incomplete byte)
        const size_t fifo_bytes = fs1;
        if (fifo_bytes == 0) { if (got_len) *got_len = 0; return true; }
        const size_t read_len = std::min(fifo_bytes, max_len);

        std::vector<uint8_t> tx(read_len + 1, 0);
        std::vector<uint8_t> rx(read_len + 1, 0);
        tx[0] = ST25R_SPI_CMD_FIFO_READ;
        if (!spi_transfer(tx.data(), rx.data(), read_len + 1)) return false;
        std::memcpy(data, rx.data() + 1, read_len);
        if (got_len) *got_len = read_len;
        return true;
    }

    bool wait_fifo_bytes(size_t min_bytes, int timeout_ms,
                         uint8_t *last_irq_main = nullptr,
                         uint8_t *last_fifo_bytes = nullptr,
                         uint8_t *last_irq_timer = nullptr)
    {
        uint8_t irq = 0;
        uint8_t fifo_b = 0;
        uint8_t irq_t = 0;
        QuietLog quiet(*this);
        const auto deadline = std::chrono::steady_clock::now() +
                              std::chrono::milliseconds(timeout_ms);
        bool first = true;
        while (std::chrono::steady_clock::now() < deadline) {
            // Do not spin the SPI bus flat out: a short pause keeps CPU usage
            // sane while still reacting well inside the ISO14443A timings.
            if (!first) std::this_thread::sleep_for(std::chrono::microseconds(200));
            first = false;
            if (!read_reg(st25r_reg::IRQ_MAIN, &irq)) return false;
            if (!read_reg(st25r_reg::IRQ_TIMER_NFC, &irq_t)) return false;
            if (!read_reg(st25r_reg::FIFO_STATUS1, &fifo_b)) return false;

            // Different ST25R3916 setups may expose slightly different IRQ bit
            // behavior. FIFO byte count is the most reliable RX readiness signal.
            if (fifo_b >= static_cast<uint8_t>(min_bytes)) {
                if (last_irq_main) *last_irq_main = irq;
                if (last_fifo_bytes) *last_fifo_bytes = fifo_b;
                if (last_irq_timer) *last_irq_timer = irq_t;
                return true;
            }

            if (last_irq_main) *last_irq_main = irq;
            if (last_fifo_bytes) *last_fifo_bytes = fifo_b;
            if (last_irq_timer) *last_irq_timer = irq_t;
        }
        return false;
    }

    void init_chip()
    {
        // Software reset + IO configuration (aligned with the probe path).
        // After SET_DEFAULT, IO_CONF2 must be restored or MISO may float and
        // read back as 0xFF.
        set_default_and_io_conf();

        // Calibrate regulators before enabling RF blocks.
        direct_cmd(st25r_cmd::ADJUST_REGULATORS);
        sleep_ms(5);

        // Oscillator only first; RX/TX are enabled for each scan cycle.
        write_reg(st25r_reg::OP_CONTROL, 0x80);
        sleep_ms(5);

        // Disable all IRQ masks (we poll IRQ_MAIN register directly)
        write_reg(st25r_reg::IRQ_MASK_MAIN, 0xFF);
        write_reg(st25r_reg::IRQ_MASK_TIMER_NFC, 0xFF);
        write_reg(st25r_reg::IRQ_MASK_ERR_WUP, 0xFF);

        // No-response timer for short-frame polling path.
        write_reg(st25r_reg::NO_RESPONSE_TIMER1, 0x00);
        write_reg(st25r_reg::NO_RESPONSE_TIMER2, 0x64);

        // Base NFCA initiator configuration.
        write_reg(st25r_reg::MODE, 0x08);
        write_reg(st25r_reg::BIT_RATE, 0x00);
        write_reg(st25r_reg::ISO14443A_NFC, 0x00);
        write_reg(st25r_reg::STREAM_MODE, 0x03);
        write_reg(st25r_reg::RX_CONF1, 0x08);
        write_reg(st25r_reg::RX_CONF2, 0x2D);
        write_reg(st25r_reg::RX_CONF3, 0xD8);
        write_reg(st25r_reg::RX_CONF4, 0x22);

        // Clear latched IRQs.
        uint8_t dummy = 0;
        read_reg(st25r_reg::IRQ_MAIN, &dummy);
        read_reg(st25r_reg::IRQ_TIMER_NFC, &dummy);
        read_reg(st25r_reg::IRQ_ERR_WUP, &dummy);
    }

    // Send REQA (7-bit) and read ATQA (2 bytes)
    // Returns true if a valid ATQA was received.
    bool send_reqa(uint8_t atqa_out[2])
    {
        // Clear FIFO and IRQ flags
        direct_cmd(st25r_cmd::CLEAR_FIFO);
        direct_cmd(st25r_cmd::CLEAR);

        // Short-frame wakeup first (wakes both IDLE and HALT cards).
        write_reg(st25r_reg::ISO14443A_NFC, 0x00);
        direct_cmd(st25r_cmd::TRANSMIT_WUPA);

        uint8_t last_irq = 0;
        uint8_t last_irq_t = 0;
        uint8_t last_fifo = 0;
        if (!wait_fifo_bytes(2, 30, &last_irq, &last_fifo, &last_irq_t)) {
            // Fallback path 1: dedicated REQA short-frame command.
            direct_cmd(st25r_cmd::CLEAR_FIFO);
            direct_cmd(st25r_cmd::CLEAR);
            write_reg(st25r_reg::ISO14443A_NFC, 0x00);
            direct_cmd(st25r_cmd::TRANSMIT_REQA);

            if (!wait_fifo_bytes(2, 30, &last_irq, &last_fifo, &last_irq_t)) {
                // Fallback path 2: explicit 7-bit REQA from FIFO.
                direct_cmd(st25r_cmd::CLEAR_FIFO);
                direct_cmd(st25r_cmd::CLEAR);
                write_reg(st25r_reg::ISO14443A_NFC, 0x00);
                write_reg(st25r_reg::NUM_TX_BYTES1, 0x00);
                write_reg(st25r_reg::NUM_TX_BYTES2, 0x07);
                uint8_t reqa = 0x26;
                write_fifo(&reqa, 1);
                direct_cmd(st25r_cmd::TRANSMIT_WITHOUT_CRC);

                if (!wait_fifo_bytes(2, 30, &last_irq, &last_fifo, &last_irq_t)) {
                    char buf[96];
                    std::snprintf(buf, sizeof(buf),
                        "REQA timeout irq=0x%02X timer=0x%02X fifo=0x%02X",
                        last_irq, last_irq_t, last_fifo);
                    NfcHexLog::get().log_event("scan", buf);
                    return false;
                }
            }
        }

        // Read ATQA from FIFO
        size_t got = 0;
        if (!read_fifo(atqa_out, 2, &got)) return false;
        if (got < 2) {
            char buf[80];
                std::snprintf(buf, sizeof(buf),
                "REQA short ATQA len=%zu", got);
            NfcHexLog::get().log_event("scan", buf);
            return false;
        }
        return true;
    }

    // ISO14443A anti-collision loop: returns UID (up to 10 bytes) and length
    bool anti_collision_loop(uint8_t uid_out[10], uint8_t *uid_len_out)
    {
        uint8_t uid[10] = {0};
        uint8_t uid_pos = 0;
        last_sak_ = 0;

        for (int cascade = 1; cascade <= 3; ++cascade) {
            const uint8_t sel_code = (cascade == 1) ? 0x93 : (cascade == 2) ? 0x95 : 0x97;

            // SDD request: SEL + NVB=0x20 (no UID bits sent)
            direct_cmd(st25r_cmd::CLEAR_FIFO);
            direct_cmd(st25r_cmd::CLEAR);

            write_reg(st25r_reg::ISO14443A_NFC, 0x01); // no CRC for SDD
            write_reg(st25r_reg::NUM_TX_BYTES1, 0x00);
            write_reg(st25r_reg::NUM_TX_BYTES2, 0x10); // 16 bits = 2 bytes

            uint8_t sdd[2] = { sel_code, 0x20 };
            write_fifo(sdd, 2);
            direct_cmd(st25r_cmd::TRANSMIT_WITHOUT_CRC);

            if (!wait_fifo_bytes(5, 40)) return false;

            // Read 5 bytes: CT/UID0, UID1, UID2, UID3, BCC
            uint8_t sdd_resp[5] = {0};
            size_t got = 0;
            if (!read_fifo(sdd_resp, 5, &got) || got < 5) return false;

            // BCC check
            if ((sdd_resp[0] ^ sdd_resp[1] ^ sdd_resp[2] ^ sdd_resp[3] ^ sdd_resp[4]) != 0) {
                return false; // BCC error
            }

            bool is_ct = (sdd_resp[0] == 0x88); // Cascade Tag → UID continues
            uint8_t uid_start = is_ct ? 1 : 0;
            uint8_t uid_bytes = is_ct ? 3 : 4;

            for (uint8_t i = 0; i < uid_bytes && uid_pos < 10; ++i) {
                uid[uid_pos++] = sdd_resp[uid_start + i];
            }

            // SELECT: SEL + NVB=0x70 + 4 UID bytes + BCC
            direct_cmd(st25r_cmd::CLEAR_FIFO);
            direct_cmd(st25r_cmd::CLEAR);

            write_reg(st25r_reg::ISO14443A_NFC, 0x00); // CRC on for SELECT
            uint8_t sel_frame[7];
            sel_frame[0] = sel_code;
            sel_frame[1] = 0x70;
            sel_frame[2] = sdd_resp[0];
            sel_frame[3] = sdd_resp[1];
            sel_frame[4] = sdd_resp[2];
            sel_frame[5] = sdd_resp[3];
            // SELECT frame must include BCC byte (ISO14443A: SEL NVB UID[4] BCC).
            sel_frame[6] = sdd_resp[4];
            write_fifo(sel_frame, 7);
            // Use TRANSMIT_WITH_CRC so the chip appends CRC
            // Number of bytes: 7 bytes excluding CRC
            {
                const uint16_t nbits = 7 * 8;
                write_reg(st25r_reg::NUM_TX_BYTES1, static_cast<uint8_t>((nbits >> 8) & 0x01));
                write_reg(st25r_reg::NUM_TX_BYTES2, static_cast<uint8_t>(nbits & 0xFF));
            }
            direct_cmd(st25r_cmd::TRANSMIT_WITH_CRC);

            if (!wait_fifo_bytes(1, 40)) return false;

            // Read SAK (1 byte + 2 CRC bytes, but we just need SAK)
            uint8_t sak_resp[3] = {0};
            size_t sak_got = 0;
            if (!read_fifo(sak_resp, 3, &sak_got) || sak_got < 1) return false;

            last_sak_ = sak_resp[0];

            // Check cascade bit in SAK
            if ((last_sak_ & 0x04) == 0) {
                // UID complete
                break;
            }
        }

        std::memcpy(uid_out, uid, uid_pos);
        *uid_len_out = uid_pos;
        return (uid_pos >= 4);
    }

    // Identify ISO14443A protocol from ATQA + SAK
    static std::string identify_protocol(const uint8_t atqa[2], uint8_t sak)
    {
        // SAK-based classification (ISO14443-3)
        if (sak == 0x08 || sak == 0x18 || sak == 0x09 ||
            sak == 0x28 || sak == 0x38 || sak == 0x88 || sak == 0x98) {
            if (sak == 0x18) return "MFC4K";
            return "MFC1K";
        }
        if (sak == 0x00) {
            // NTAG / MIFARE Ultralight
            if (atqa[0] == 0x44) return "NTAG213";
            if (atqa[0] == 0x04 && atqa[1] == 0x00) return "MFUL";
            return "ISO14443A";
        }
        if ((sak & 0x20) != 0) return "ISO14443A"; // ISO-DEP
        return "ISO14443A";
    }

    // ── Gen1A magic card detection + dump ─────────────────────────────────────

    // Send a 7-bit short frame and check for positive ACK nibble (0x0A).
    bool gen1a_7bit_cmd_ack(uint8_t cmd)
    {
        const uint8_t iso_profiles[2] = {0x00, 0x40};
        for (uint8_t iso : iso_profiles) {
            direct_cmd(st25r_cmd::CLEAR_FIFO);
            direct_cmd(st25r_cmd::CLEAR);
            write_reg(st25r_reg::ISO14443A_NFC, iso);
            // 7-bit frame: NUM_TX_BYTES2 = 0x07 (0 full bytes + 7 bits last byte)
            write_reg(st25r_reg::NUM_TX_BYTES1, 0x00);
            write_reg(st25r_reg::NUM_TX_BYTES2, 0x07);
            write_fifo(&cmd, 1);
            direct_cmd(st25r_cmd::TRANSMIT_WITHOUT_CRC);
            uint8_t last_irq = 0, last_fifo = 0, last_irq_t = 0;
            if (!wait_fifo_bytes(1, 30, &last_irq, &last_fifo, &last_irq_t)) continue;
            uint8_t ack = 0;
            size_t got = 0;
            if (!read_fifo(&ack, 1, &got) || got < 1) continue;
            // Positive ACK nibble = 0x0A (some cards expose it in high nibble).
            const uint8_t lo = static_cast<uint8_t>(ack & 0x0F);
            const uint8_t hi = static_cast<uint8_t>((ack >> 4) & 0x0F);
            if (lo == 0x0A || hi == 0x0A) return true;
        }
        return false;
    }

    // Send a full-byte command (no CRC) and check for positive ACK nibble.
    bool gen1a_fullbyte_cmd_ack(uint8_t cmd)
    {
        const uint8_t iso_profiles[2] = {0x00, 0x40};
        for (uint8_t iso : iso_profiles) {
            direct_cmd(st25r_cmd::CLEAR_FIFO);
            direct_cmd(st25r_cmd::CLEAR);
            write_reg(st25r_reg::ISO14443A_NFC, iso);
            // Force full-byte frame length (8 bits) so 0x43 is not sent as 7-bit.
            write_reg(st25r_reg::NUM_TX_BYTES1, 0x00);
            write_reg(st25r_reg::NUM_TX_BYTES2, 0x08);
            write_fifo(&cmd, 1);
            direct_cmd(st25r_cmd::TRANSMIT_WITHOUT_CRC);
            uint8_t last_irq = 0, last_fifo = 0, last_irq_t = 0;
            if (!wait_fifo_bytes(1, 30, &last_irq, &last_fifo, &last_irq_t)) continue;
            uint8_t ack = 0;
            size_t got = 0;
            if (!read_fifo(&ack, 1, &got) || got < 1) continue;
            const uint8_t lo = static_cast<uint8_t>(ack & 0x0F);
            const uint8_t hi = static_cast<uint8_t>((ack >> 4) & 0x0F);
            if (lo == 0x0A || hi == 0x0A) return true;
        }
        return false;
    }

    // HALT current tag before re-selecting. Response is not required.
    void gen1a_send_halt()
    {
        uint8_t halt[2] = {0x50, 0x00};
        direct_cmd(st25r_cmd::CLEAR_FIFO);
        direct_cmd(st25r_cmd::CLEAR);
        write_reg(st25r_reg::ISO14443A_NFC, 0x00);
        write_fifo(halt, 2);
        direct_cmd(st25r_cmd::TRANSMIT_WITH_CRC);
        sleep_ms(2);
    }

public:
    // Check if the currently-selected card is a Gen1A magic card.
    // Requires the card to have been previously selected (readCard completed).
    // Gen1A backdoor: 7-bit 0x40 → ACK, then full-byte 0x43 → ACK.
    bool is_gen1a()
    {
#if defined(__linux__)
        if (fd_ < 0) return false;
        if (!gen1a_7bit_cmd_ack(0x40)) return false;
        return gen1a_fullbyte_cmd_ack(0x43);
#else
        return false;
#endif
    }

    // Read one 16-byte MFC block using plain READ command (0x30).
    // Card must be in Gen1A unlocked state (call is_gen1a() first).
    bool gen1a_read_block(uint8_t block, uint8_t data[16])
    {
#if defined(__linux__)
        if (fd_ < 0) return false;

        auto try_read = [&](uint8_t iso_mode, bool with_crc_cmd, bool append_crc) -> bool {
            direct_cmd(st25r_cmd::CLEAR_FIFO);
            direct_cmd(st25r_cmd::CLEAR);
            write_reg(st25r_reg::ISO14443A_NFC, iso_mode);

            uint8_t tx[4] = {0x30, block, 0x00, 0x00};
            size_t tx_len = 2;
            if (append_crc) {
                const uint16_t crc = crc_a(tx, 2);
                tx[2] = static_cast<uint8_t>(crc & 0xFF);
                tx[3] = static_cast<uint8_t>((crc >> 8) & 0xFF);
                tx_len = 4;
            }

            write_reg(st25r_reg::NUM_TX_BYTES1, 0x00);
            write_reg(st25r_reg::NUM_TX_BYTES2, static_cast<uint8_t>(tx_len * 8));
            write_fifo(tx, tx_len);
            direct_cmd(with_crc_cmd ? st25r_cmd::TRANSMIT_WITH_CRC
                                    : st25r_cmd::TRANSMIT_WITHOUT_CRC);

            if (!wait_fifo_bytes(16, 90)) return false;

            size_t got = 0;
            uint8_t buf[20] = {0};
            if (!read_fifo(buf, sizeof(buf), &got) || got < 16) return false;
            std::memcpy(data, buf, 16);
            return true;
        };

        // Order mirrors proven I2C strategy: native first, then raw+CRC,
        // each with normal and no-rx-par receive profiles.
        if (try_read(0x00, true,  false)) return true;
        if (try_read(0x40, true,  false)) return true;
        if (try_read(0x00, false, true )) return true;
        if (try_read(0x40, false, true )) return true;
        return false;
#else
        return false;
#endif
    }

    // Scan a card, verify it is Gen1A, and dump all 64 blocks.
    // out_info receives the card UID/ATQA/SAK (may be nullptr).
    // out_blocks receives 64 × 16-byte blocks (may be nullptr for detect-only).
    bool scan_and_dump_gen1a(I2cCardInfo *out_info,
                             std::vector<std::vector<uint8_t>> *out_blocks,
                             std::string *error)
    {
#if defined(__linux__)
        if (fd_ < 0) {
            if (error) *error = "SPI device not open";
            return false;
        }

        I2cCardInfo local_info;
        if (!select_card_iso14443a(out_info ? out_info : &local_info, true)) {
            if (error) *error = "No card detected";
            return false;
        }

        bool unlocked = is_gen1a();
        if (!unlocked) {
            // Some cards require a HALT + reselection before backdoor unlock.
            gen1a_send_halt();
            I2cCardInfo retry_info;
            if (select_card_iso14443a(&retry_info, true)) {
                if (out_info) *out_info = retry_info;
                unlocked = is_gen1a();
            }
        }
        if (!unlocked) {
            // Final retry without HALT to recover from timing-sensitive cards.
            I2cCardInfo retry_info;
            if (select_card_iso14443a(&retry_info, true)) {
                if (out_info) *out_info = retry_info;
                unlocked = is_gen1a();
            }
        }

        if (!unlocked) {
            set_rf_field(false);
            if (error) *error = "Not a Gen1A magic card";
            return false;
        }

        if (!out_blocks) {
            set_rf_field(false);
            return true; // detect only
        }

        out_blocks->clear();
        int failures = 0;
        for (int blk = 0; blk < 64; ++blk) {
            std::vector<uint8_t> block(16, 0xFF);
            if (!gen1a_read_block(static_cast<uint8_t>(blk), block.data())) {
                ++failures;
            }
            out_blocks->push_back(std::move(block));
        }

        set_rf_field(false);
        if (failures > 0 && error) {
            char buf[64];
            std::snprintf(buf, sizeof(buf), "dump completed with %d block read errors", failures);
            *error = buf;
        }
        return true;
#else
        if (error) *error = "SPI not supported";
        return false;
#endif
    }

    // Read-only magic-card generation probe. Returns a short human label by
    // trying, in order: the Gen1A 7-bit backdoor (0x40/0x43) and the Gen4/GTU
    // "Ultimate Magic" config read (CF <pwd> C6, default password 00000000).
    // Both are non-destructive (no block is written). A normal card / locked
    // Gen2-CUID answers neither probe.
    std::string magic_probe_label()
    {
#if defined(__linux__)
        if (fd_ < 0) return "Unknown";

        // Gen1A backdoor (UID always writable).
        {
            I2cCardInfo ci;
            if (select_card_iso14443a(&ci, true) && is_gen1a()) {
                set_rf_field(false);
                return "Gen1A (UID writable)";
            }
        }
        // Gen4/GTU Ultimate Magic: config read with the default password.
        {
            I2cCardInfo ci;
            if (select_card_iso14443a(&ci, true)) {
                const uint8_t cmd[6] = {0xCF, 0x00, 0x00, 0x00, 0x00, 0xC6};
                uint8_t rx[64] = {0};
                uint8_t rx_len = sizeof(rx);
                if (st25r_nfca_transceive(cmd, sizeof(cmd), true, rx, rx_len,
                                          60, 0x00, false, 0) && rx_len >= 4) {
                    set_rf_field(false);
                    return "Gen4/GTU (default pwd)";
                }
            }
        }
        set_rf_field(false);
        return "Normal / Gen2-CUID / locked";
#else
        return "Unknown";
#endif
    }

    // Write one 16-byte MFC block on a Gen1A magic card via the backdoor
    // WRITE sequence (no crypto1 auth). Card must already be in the Gen1A
    // unlocked state (call is_gen1a() first). The MIFARE write is two frames:
    //   1) cmd 0xA0 + block addr (+CRC) → 4-bit ACK nibble 0x0A
    //   2) 16 data bytes (+CRC)          → 4-bit ACK nibble 0x0A
    bool gen1a_write_block(uint8_t block, const uint8_t data[16])
    {
#if defined(__linux__)
        if (fd_ < 0) return false;

        // Send a frame (hardware appends CRC) and expect a 4-bit ACK (0x0A).
        auto send_with_crc_expect_ack = [&](const uint8_t *buf, size_t len) -> bool {
            for (uint8_t iso : {uint8_t(0x00), uint8_t(0x40)}) {
                direct_cmd(st25r_cmd::CLEAR_FIFO);
                direct_cmd(st25r_cmd::CLEAR);
                write_reg(st25r_reg::ISO14443A_NFC, iso);
                write_reg(st25r_reg::NUM_TX_BYTES1, 0x00);
                write_reg(st25r_reg::NUM_TX_BYTES2, static_cast<uint8_t>(len * 8));
                write_fifo(buf, len);
                direct_cmd(st25r_cmd::TRANSMIT_WITH_CRC);
                uint8_t last_irq = 0, last_fifo = 0, last_irq_t = 0;
                if (!wait_fifo_bytes(1, 60, &last_irq, &last_fifo, &last_irq_t)) continue;
                uint8_t ack = 0;
                size_t got = 0;
                if (!read_fifo(&ack, 1, &got) || got < 1) continue;
                const uint8_t lo = static_cast<uint8_t>(ack & 0x0F);
                const uint8_t hi = static_cast<uint8_t>((ack >> 4) & 0x0F);
                if (lo == 0x0A || hi == 0x0A) return true;
            }
            return false;
        };

        const uint8_t cmd[2] = {0xA0, block};
        if (!send_with_crc_expect_ack(cmd, 2)) return false;
        sleep_ms(1);
        uint8_t payload[16];
        std::memcpy(payload, data, 16);
        if (!send_with_crc_expect_ack(payload, 16)) return false;
        sleep_ms(1);
        return true;
#else
        (void)block; (void)data;
        return false;
#endif
    }

    // Robustly drive the card into the Gen1A unlocked state (several HALT +
    // reselect + backdoor attempts). Returns true once unlocked.
    bool gen1a_unlock_robust(int attempts = 5)
    {
        for (int t = 0; t < attempts; ++t) {
            I2cCardInfo ci;
            if (select_card_iso14443a(&ci, true) && is_gen1a()) return true;
            gen1a_send_halt();
            sleep_ms(3);
        }
        return false;
    }

    // Write block 0 (UID) via the Gen1A backdoor and verify by reading it back.
    // Many "Gen2" fobs ACK an authenticated block-0 write but silently keep the
    // old UID; the UID only changes through the backdoor. Returns true only when
    // the read-back UID matches the first 4 bytes written.
    bool gen1a_write_block0_verified(const uint8_t blk0[16])
    {
#if defined(__linux__)
        if (fd_ < 0) return false;
        if (!gen1a_unlock_robust()) { set_rf_field(false); return false; }

        bool wrote = false;
        for (int t = 0; t < 3 && !wrote; ++t) {
            wrote = gen1a_write_block(0, blk0);
            if (!wrote) { sleep_ms(5); gen1a_unlock_robust(2); }
        }
        if (!wrote) { set_rf_field(false); return false; }

        // Verify: re-unlock and read block 0 back; compare the UID bytes.
        bool verified = false;
        if (gen1a_unlock_robust(3)) {
            uint8_t rb[16] = {0};
            if (gen1a_read_block(0, rb) && std::memcmp(rb, blk0, 4) == 0) {
                verified = true;
            }
        }
        set_rf_field(false);
        return verified;
#else
        (void)blk0;
        return false;
#endif
    }

    // True if `block` is a sector trailer in a 4K (256-block) layout.
    // Sectors 0..31: 4 blocks each (trailer = block%4==3).
    // Sectors 32..39: 16 blocks each (trailer = (block-128)%16==15).
    static bool mfc_block_is_trailer(int block)
    {
        if (block < 128) return (block % 4) == 3;
        return ((block - 128) % 16) == 15;
    }

    // Validate a sector trailer's access-bit integrity (bytes 6/7/8) using the
    // standard inverted-nibble check, so a corrupt trailer is not written (which
    // could permanently brick the sector). Returns true when the bits are sane.
    static bool mfc_access_bits_valid(const uint8_t *trailer16)
    {
        const uint8_t b6 = trailer16[6], b7 = trailer16[7], b8 = trailer16[8];
        auto hi = [](uint8_t x) { return static_cast<uint8_t>((x >> 4) & 0x0F); };
        auto lo = [](uint8_t x) { return static_cast<uint8_t>(x & 0x0F); };
        const uint8_t C1 = hi(b7), C2 = lo(b8), C3 = hi(b8);
        const uint8_t iC1 = lo(b6), iC2 = hi(b6), iC3 = lo(b7);
        return ((C1 ^ iC1) == 0x0F) && ((C2 ^ iC2) == 0x0F) && ((C3 ^ iC3) == 0x0F);
    }

    // Clone a MIFARE Classic dump onto a Gen1A magic card.
    //   blocks         : parsed dump, one 16-byte entry per block (64 or 256).
    //   write_trailers : when false, sector trailers are skipped entirely; when
    //                    true, a trailer is written only if its access bits pass
    //                    mfc_access_bits_valid() (otherwise skipped + counted as
    //                    a skip, never a failure).
    //   written/failed : atomic counters updated as blocks are written (nullable).
    //   cancel         : set true to abort mid-write (nullable).
    // Returns true if the card unlocked and the loop ran (check *failed for
    // per-block errors).
    bool scan_and_write_mfc_gen1a(const std::vector<std::vector<uint8_t>> &blocks,
                                  bool write_trailers,
                                  std::atomic<int> *written,
                                  std::atomic<int> *failed,
                                  std::atomic<int> *skipped,
                                  std::atomic<bool> *cancel,
                                  const std::function<void(const std::string &)> *log,
                                  std::string *error)
    {
#if defined(__linux__)
        auto emit = [&](const std::string &s) { if (log && *log) (*log)(s); };
        if (fd_ < 0) { if (error) *error = "SPI device not open"; return false; }
        if (blocks.empty()) { if (error) *error = "empty dump"; return false; }

        emit("  unlocking Gen1A backdoor...");
        I2cCardInfo info;
        if (!select_card_iso14443a(&info, true)) {
            if (error) *error = "No card detected";
            return false;
        }
        bool unlocked = is_gen1a();
        if (!unlocked) {
            gen1a_send_halt();
            I2cCardInfo retry;
            if (select_card_iso14443a(&retry, true)) unlocked = is_gen1a();
        }
        if (!unlocked) {
            I2cCardInfo retry;
            if (select_card_iso14443a(&retry, true)) unlocked = is_gen1a();
        }
        if (!unlocked) {
            set_rf_field(false);
            if (error) *error = "Not a Gen1A magic card";
            return false;
        }
        emit("  unlocked, writing blocks...");

        const int total = static_cast<int>(blocks.size());
        for (int blk = 0; blk < total; ++blk) {
            if (cancel && cancel->load()) {
                set_rf_field(false);
                if (error) *error = "cancelled";
                return false;
            }
            const auto &b = blocks[static_cast<size_t>(blk)];
            if (b.size() != 16) { if (skipped) ++*skipped; continue; }

            const bool is_trailer = mfc_block_is_trailer(blk);
            if (is_trailer) {
                if (!write_trailers) { if (skipped) ++*skipped; continue; }
                if (!mfc_access_bits_valid(b.data())) {
                    if (skipped) ++*skipped;
                    char m[48];
                    std::snprintf(m, sizeof(m), "  blk %d trailer: bad access bits, skip", blk);
                    emit(m);
                    continue;
                }
            }

            bool ok = false;
            for (int attempt = 0; attempt < 3 && !ok; ++attempt) {
                ok = gen1a_write_block(static_cast<uint8_t>(blk), b.data());
                if (!ok) sleep_ms(3);
            }
            if (ok) { if (written) ++*written; }
            else    { if (failed)  ++*failed; }

            // Report progress every 16 blocks (and on the final block) so the UI
            // log shows live activity during the write.
            if ((blk % 16) == 15 || blk == total - 1) {
                char m[72];
                std::snprintf(m, sizeof(m), "  wrote %d/%d (ok %d, err %d, skip %d)",
                              blk + 1, total,
                              written ? written->load() : 0,
                              failed ? failed->load() : 0,
                              skipped ? skipped->load() : 0);
                emit(m);
            }
        }

        set_rf_field(false);
        return true;
#else
        (void)blocks; (void)write_trailers; (void)written; (void)failed;
        (void)skipped; (void)cancel; (void)log;
        if (error) *error = "SPI not supported";
        return false;
#endif
    }

    // Clone an MFC dump onto a Gen2/CUID magic card using authenticated crypto1
    // writes (block 0 is writable on these cards). The fob is authenticated with
    // its CURRENT keys — for a blank magic card that is FFFFFFFFFFFF; fob_keys
    // (JSON + .dic) and the dump's own trailer keys are also tried so a re-clone
    // of an already-written fob still works.
    bool scan_and_write_mfc_gen2(const std::vector<std::vector<uint8_t>> &blocks,
                                 const std::vector<std::string> *fob_keys,
                                 bool write_trailers,
                                 std::atomic<int> *written,
                                 std::atomic<int> *failed,
                                 std::atomic<int> *skipped,
                                 std::atomic<bool> *cancel,
                                 const std::function<void(const std::string &)> *log,
                                 std::string *error)
    {
#if defined(__linux__)
        auto emit = [&](const std::string &s) { if (log && *log) (*log)(s); };
        if (fd_ < 0) { if (error) *error = "SPI device not open"; return false; }
        if (blocks.empty()) { if (error) *error = "empty dump"; return false; }

        const int total = static_cast<int>(blocks.size());
        const int sector_count = (total >= 256) ? 40 : (total >= 64 ? 16 : 5);

        std::vector<uint8_t> uid0;
        uint8_t sak0 = 0;
        if (!st25r_nfca_select_uid(uid0, sak0) || uid0.empty()) {
            if (error) *error = "No card detected";
            set_rf_field(false);
            return false;
        }
        const std::string selected_uid = hex_compact(uid0.data(), uid0.size());

        // Candidate keys to authenticate the FOB (not the dump): defaults, the
        // user dictionary, and every distinct key present in the dump trailers.
        std::vector<std::array<uint8_t, 6>> cand = mfc_default_keys();
        append_external_mfc_keys(cand, fob_keys);
        for (int s = 0; s < sector_count; ++s) {
            const int tb = mfc_sector_trailer_block(s);
            if (tb < 0 || tb >= total) continue;
            const auto &tr = blocks[static_cast<size_t>(tb)];
            if (tr.size() != 16) continue;
            std::array<uint8_t, 6> ka{}, kb{};
            for (int i = 0; i < 6; ++i) { ka[i] = tr[i]; kb[i] = tr[10 + i]; }
            if (std::find(cand.begin(), cand.end(), ka) == cand.end()) cand.push_back(ka);
            if (std::find(cand.begin(), cand.end(), kb) == cand.end()) cand.push_back(kb);
        }

        // Select the card afresh and return its UID bytes (same card only).
        auto reselect = [&](std::vector<uint8_t> &su) -> bool {
            uint8_t ss = 0;
            if (!st25r_nfca_select_uid(su, ss)) return false;
            return hex_compact(su.data(), su.size()) == selected_uid;
        };

        // Authenticate the fob's sector with the first candidate key that works,
        // trying key A then key B. Returns the live crypto session.
        auto auth_sector = [&](int trailer_block, Crypto1Local &crypto) -> bool {
            for (const auto &k : cand) {
                std::vector<uint8_t> su;
                if (reselect(su) &&
                    st25r_mfc_authenticate(0x60, static_cast<uint8_t>(trailer_block), k, su, crypto))
                    return true;
                su.clear();
                if (reselect(su) &&
                    st25r_mfc_authenticate(0x61, static_cast<uint8_t>(trailer_block), k, su, crypto))
                    return true;
            }
            return false;
        };

        emit("  Gen2/CUID authenticated clone...");
        bool any_auth = false;

        for (int sector = 0; sector < sector_count; ++sector) {
            if (cancel && cancel->load()) {
                set_rf_field(false);
                if (error) *error = "cancelled";
                return false;
            }
            const int first_block = mfc_sector_first_block(sector);
            const int sector_blocks = mfc_sector_block_count(sector);
            const int trailer_block = mfc_sector_trailer_block(sector);

            Crypto1Local crypto;
            if (!auth_sector(trailer_block, crypto)) {
                // Can't auth this sector on the fob: count its blocks as failed.
                for (int i = 0; i < sector_blocks; ++i) { if (failed) ++*failed; }
                char m[56];
                std::snprintf(m, sizeof(m), "  sector %d: fob auth FAIL, skip", sector);
                emit(m);
                continue;
            }
            any_auth = true;

            // Write data blocks first, trailer last.
            for (int i = 0; i < sector_blocks; ++i) {
                const int block = first_block + i;
                const bool is_trailer = (block == trailer_block);
                const auto &b = blocks[static_cast<size_t>(block)];
                if (b.size() != 16) { if (skipped) ++*skipped; continue; }
                if (is_trailer) {
                    if (!write_trailers) { if (skipped) ++*skipped; continue; }
                    if (!mfc_access_bits_valid(b.data())) {
                        if (skipped) ++*skipped;
                        char m[56];
                        std::snprintf(m, sizeof(m), "  blk %d trailer: bad access, skip", block);
                        emit(m);
                        continue;
                    }
                }
                bool ok = st25r_mfc_write_block(crypto, static_cast<uint8_t>(block), b.data());
                if (!ok) {
                    // Re-auth once and retry (a failed write desyncs the session).
                    Crypto1Local c2;
                    if (auth_sector(trailer_block, c2)) {
                        crypto = c2;
                        ok = st25r_mfc_write_block(crypto, static_cast<uint8_t>(block), b.data());
                    }
                }
                if (ok) { if (written) ++*written; }
                else    { if (failed)  ++*failed; }
            }

            {
                char m[72];
                std::snprintf(m, sizeof(m), "  sector %d/%d done (ok %d, err %d, skip %d)",
                              sector + 1, sector_count,
                              written ? written->load() : 0,
                              failed ? failed->load() : 0,
                              skipped ? skipped->load() : 0);
                emit(m);
            }
        }

        set_rf_field(false);
        if (!any_auth) {
            if (error) *error = "fob auth failed on all sectors (unknown keys?)";
            return false;
        }
        return true;
#else
        (void)blocks; (void)fob_keys; (void)write_trailers; (void)written;
        (void)failed; (void)skipped; (void)cancel; (void)log;
        if (error) *error = "SPI not supported";
        return false;
#endif
    }

    // Clone an MFC dump onto a magic card, auto-detecting the generation:
    // try the Gen1A backdoor first; if the card is not Gen1A, fall back to a
    // Gen2/CUID authenticated clone. `fob_keys` are extra keys to authenticate
    // a Gen2 fob (JSON + .dic); ignored for Gen1A.
    bool scan_and_write_mfc_auto(const std::vector<std::vector<uint8_t>> &blocks,
                                 const std::vector<std::string> *fob_keys,
                                 bool write_trailers,
                                 std::atomic<int> *written,
                                 std::atomic<int> *failed,
                                 std::atomic<int> *skipped,
                                 std::atomic<bool> *cancel,
                                 const std::function<void(const std::string &)> *log,
                                 std::string *error)
    {
#if defined(__linux__)
        auto emit = [&](const std::string &s) { if (log && *log) (*log)(s); };
        if (fd_ < 0) { if (error) *error = "SPI device not open"; return false; }

        // Probe Gen1A backdoor.
        I2cCardInfo info;
        bool is_g1a = false;
        if (select_card_iso14443a(&info, true)) {
            is_g1a = is_gen1a();
            if (!is_g1a) {
                gen1a_send_halt();
                I2cCardInfo retry;
                if (select_card_iso14443a(&retry, true)) is_g1a = is_gen1a();
            }
        }

        if (is_g1a) {
            emit("  detected Gen1A magic (backdoor).");
            return scan_and_write_mfc_gen1a(blocks, write_trailers, written, failed,
                                            skipped, cancel, log, error);
        }
        emit("  not Gen1A -> trying Gen2/CUID authenticated write.");
        const bool ran = scan_and_write_mfc_gen2(blocks, fob_keys, write_trailers, written,
                                                 failed, skipped, cancel, log, error);
        // Gen2 auth-write usually ACKs block 0 but keeps the old UID; the UID
        // only changes via the Gen1A backdoor. If the dump has a block 0, try
        // the backdoor and verify the UID actually changed.
        if (ran && !blocks.empty() && blocks[0].size() == 16 &&
            !(cancel && cancel->load())) {
            emit("  setting UID (block 0) via Gen1A backdoor...");
            if (gen1a_write_block0_verified(blocks[0].data())) {
                emit("  UID/block0 written and verified OK.");
            } else {
                emit("  block0 NOT changed: fob UID is locked (not Gen1A-writable).");
                emit("  -> data cloned, but the reader keys on UID: needs a Gen1A fob.");
            }
        }
        return ran;
#else
        (void)blocks; (void)fob_keys; (void)write_trailers; (void)written;
        (void)failed; (void)skipped; (void)cancel; (void)log;
        if (error) *error = "SPI not supported";
        return false;
#endif
    }

    // Standard NTAG/MFU dump without Gen1A backdoor. Reads pages via READ cmd.
    bool scan_and_dump_mfu(I2cCardInfo *out_info,
                           std::vector<std::vector<uint8_t>> *out_blocks,
                           int *out_pages,
                           std::string *error)
    {
#if defined(__linux__)
        if (fd_ < 0) {
            if (error) *error = "SPI device not open";
            return false;
        }

        I2cCardInfo local_info;
        if (!select_card_iso14443a(out_info ? out_info : &local_info, true)) {
            if (error) *error = "No card detected";
            return false;
        }

        const auto &info = out_info ? *out_info : local_info;
        // SPI returns ATQA in LSB-first wire order ("4400" for NTAG).
        // Normalize to canonical "0044" for comparison.
        auto norm4 = [](const std::string &s) -> std::string {
            if (s.size() == 4) return s.substr(2, 2) + s.substr(0, 2);
            return s;
        };
        const std::string atqa_norm = norm4(info.atqa_hex);
        const bool is_ntag = (info.sak_hex == "00" && atqa_norm == "0044");
        if (!is_ntag) {
            set_rf_field(false);
            if (error) *error = "Not an NTAG/MFU card";
            return false;
        }

        // Default NTAG213 = 45 pages
        int total_pages = 45;
        uint8_t version[8] = {0};
        if (mfu_read_block(0x60, 0, version, 8)) {
            if (version[6] == 0x0B || version[6] == 0x0E ||
                version[6] == 0x0F || version[6] == 0x11) total_pages = 45;
            else if (version[6] == 0x12) total_pages = 135;
            else if (version[6] == 0x13) total_pages = 231;
        }

        if (out_pages) *out_pages = total_pages;

        if (!out_blocks) {
            set_rf_field(false);
            return true;
        }

        out_blocks->clear();
        int failures = 0;
        for (int pg = 0; pg < total_pages; pg += 4) {
            uint8_t buf[16] = {0};
            if (mfu_read_block(0x30, static_cast<uint8_t>(pg), buf, 16)) {
                for (int i = 0; i < 4 && (pg + i) < total_pages; ++i) {
                    std::vector<uint8_t> block(buf + i*4, buf + i*4 + 4);
                    out_blocks->push_back(std::move(block));
                }
            } else {
                ++failures;
                for (int i = 0; i < 4 && (pg + i) < total_pages; ++i) {
                    out_blocks->push_back({0x00, 0x00, 0x00, 0x00});
                }
            }
        }

        set_rf_field(false);
        if (failures > 0 && error) {
            char buf[64];
            std::snprintf(buf, sizeof(buf), "dump completed with %d page read errors", failures);
            *error = buf;
        }
        return true;
#else
        if (error) *error = "SPI not supported";
        return false;
#endif
    }

private:
    bool mfu_read_block(uint8_t cmd, uint8_t param, uint8_t *data, size_t data_len)
    {
#if defined(__linux__)
        if (fd_ < 0) return false;

        auto try_read = [&](uint8_t iso_mode, bool with_crc_cmd, bool append_crc) -> bool {
            direct_cmd(st25r_cmd::CLEAR_FIFO);
            direct_cmd(st25r_cmd::CLEAR);
            write_reg(st25r_reg::ISO14443A_NFC, iso_mode);

            uint8_t tx[4] = {cmd, param, 0x00, 0x00};
            size_t tx_len = 2;
            if (append_crc) {
                const uint16_t crc = crc_a(tx, 2);
                tx[2] = static_cast<uint8_t>(crc & 0xFF);
                tx[3] = static_cast<uint8_t>((crc >> 8) & 0xFF);
                tx_len = 4;
            }

            write_reg(st25r_reg::NUM_TX_BYTES1, 0x00);
            write_reg(st25r_reg::NUM_TX_BYTES2, static_cast<uint8_t>(tx_len * 8));
            write_fifo(tx, tx_len);
            direct_cmd(with_crc_cmd ? st25r_cmd::TRANSMIT_WITH_CRC
                                    : st25r_cmd::TRANSMIT_WITHOUT_CRC);

            if (!wait_fifo_bytes(static_cast<uint8_t>(data_len), 90)) return false;

            size_t got = 0;
            uint8_t buf[32] = {0};
            if (!read_fifo(buf, sizeof(buf), &got) || got < data_len) return false;
            std::memcpy(data, buf, data_len);
            return true;
        };

        if (try_read(0x00, true,  false)) return true;
        if (try_read(0x40, true,  false)) return true;
        if (try_read(0x00, false, true )) return true;
        if (try_read(0x40, false, true )) return true;
        return false;
#else
        (void)cmd; (void)param; (void)data; (void)data_len;
        return false;
#endif
    }

public:
    // ── ISO15693 / NFC-V support (SubCarrierStream mode) ───────────────────────

    // ISO15693 CRC-16 (poly=0x8408 reflected, init=0xFFFF, xor-out=0xFFFF)
    static uint16_t crc16_iso15693(const uint8_t *data, size_t len)
    {
        uint16_t crc = 0xFFFF;
        for (size_t i = 0; i < len; i++) {
            uint8_t b = data[i];
            for (int j = 0; j < 8; j++) {
                uint8_t mix = (uint8_t)((crc ^ b) & 1);
                crc >>= 1;
                if (mix) crc ^= 0x8408;
                b >>= 1;
            }
        }
        return crc ^ 0xFFFF;
    }

    // Decode Manchester-encoded ISO15693 response from raw FIFO bytes.
    static bool decode_vicc_manchester(const uint8_t *buf, uint8_t len,
                                       uint8_t *out, uint8_t &out_len)
    {
        if (!buf || len == 0) return false;
        if ((buf[0] & 0x1F) != 0x17) return false;

        const uint32_t manBits    = (uint32_t)len * 8;
        const uint32_t maxPayBits = (manBits > 5) ? ((manBits - 5) / 2) : 0;
        const uint32_t outBufLen  = (maxPayBits + 7) / 8;
        if (outBufLen == 0) return false;
        std::memset(out, 0, outBufLen < 32 ? outBufLen : 32);

        uint16_t mp = 5, bp = 0;
        for (; mp < (uint16_t)(manBits - 2); mp += 2) {
            bool isEOF = false;
            uint8_t man = (buf[mp / 8] >> (mp % 8)) & 1;
            man |= (uint8_t)(((buf[(mp + 1) / 8] >> ((mp + 1) % 8)) & 1) << 1);

            if (man == 1) { bp++; }
            else if (man == 2) {
                uint16_t bpos = bp / 8;
                if (bpos < outBufLen && bpos < 32) out[bpos] |= (uint8_t)(1 << (bp % 8));
                bp++;
            }

            if ((bp % 8) == 0) {
                uint16_t byte_pos = (uint16_t)(mp / 8);
                if (byte_pos + 1 < len) {
                    if (((buf[byte_pos] & 0xE0) == 0xA0) && (buf[byte_pos + 1] == 0x03)) {
                        isEOF = true;
                    }
                }
            }
            if ((man == 0 || man == 3) && !isEOF) return false;
            if (bp >= (uint16_t)(outBufLen * 8) || isEOF) break;
        }

        uint8_t out_bytes = (uint8_t)(bp / 8);
        if (out_bytes < 3) return false;
        if ((bp % 8) != 0) return false;

        uint16_t crc_calc = crc16_iso15693(out, out_bytes - 2);
        uint16_t crc_rx   = ((uint16_t)out[out_bytes - 1] << 8) | out[out_bytes - 2];
        if (crc_calc != crc_rx) return false;

        out_len = out_bytes - 2;
        return true;
    }

    // Encode ISO15693 command as PPM stream for SubCarrierStream TX.
    static uint8_t encode_nfcv_1of4(uint8_t *out, const uint8_t *data, uint8_t len)
    {
        static const uint8_t SYM4[4] = {0x02, 0x08, 0x20, 0x80};
        uint16_t crc = crc16_iso15693(data, len);
        uint8_t frame[64], flen = 0;
        for (uint8_t i = 0; i < len && flen < 60; i++) frame[flen++] = data[i];
        frame[flen++] = (uint8_t)(crc & 0xFF);
        frame[flen++] = (uint8_t)(crc >> 8);

        uint8_t pos = 0;
        out[pos++] = 0x21;  // SOF_1OF4
        for (uint8_t i = 0; i < flen; i++) {
            uint8_t b = frame[i];
            for (int j = 0; j < 4; j++) { out[pos++] = SYM4[b & 3]; b >>= 2; }
        }
        out[pos++] = 0x04;  // EOF
        return pos;
    }

    // Configure ST25R3916 for ISO15693 SubCarrierStream mode.
    bool configure_nfcv()
    {
        direct_cmd(st25r_cmd::STOP);  // 0xC2
        usleep(5000);
        write_reg(st25r_reg::OP_CONTROL, 0x80);
        usleep(5000);

        write_reg(st25r_reg::RX_CONF1, 0x13);
        write_reg(st25r_reg::RX_CONF2, 0x2D);
        write_reg(st25r_reg::RX_CONF3, 0x00);
        write_reg(st25r_reg::RX_CONF4, 0x00);
        write_reg(0x28, 0x70);               // TX driver 40% modulation
        write_reg(st25r_reg::IO_CONF1, 0x07);
        write_reg(st25r_reg::IO_CONF2, 0x20); // AAT enable
        write_reg(st25r_reg::OP_CONTROL, 0x83); // OSC + en_fd
        write_reg(st25r_reg::STREAM_MODE, 0x38);
        write_reg(st25r_reg::AUX, 0x02);
        write_spaceb(0x05, 0x40);
        write_spaceb(0x06, 0x14);
        write_spaceb(0x0B, 0x0C);
        write_spaceb(0x0C, 0x13);
        write_spaceb(0x0D, 0x01);
        write_spaceb(0x0E, 0x00);
        write_spaceb(0x0F, 0x00);
        write_spaceb(0x10, 0x10);
        write_spaceb(0x11, 0x7C);
        write_spaceb(0x12, 0x80);
        write_reg(st25r_reg::MODE, 0x70);     // SubCarrierStream mode

        direct_cmd(st25r_cmd::NFCA_INITIAL_RF_COLLISION_AVOID);  // 0xC8 NFC Init Field On
        usleep(5000);
        uint8_t op = 0;
        read_reg(st25r_reg::OP_CONTROL, &op);
        write_reg(st25r_reg::OP_CONTROL, op | 0x40);  // rx_en
        return true;
    }

    // Restore ST25R3916 to ISO14443A mode after ISO15693.
    void restore_iso14443a()
    {
        direct_cmd(st25r_cmd::STOP);
        usleep(5000);
        // Full software reset to recover from SubCarrierStream mode
        set_default_and_io_conf();
        direct_cmd(st25r_cmd::ADJUST_REGULATORS);
        write_reg(st25r_reg::OP_CONTROL, 0x80);
    }

    // SubCarrierStream transceive for ISO15693.
    bool nfcv_transceive(const uint8_t *req, uint8_t req_len,
                         uint8_t *decoded, uint8_t &decoded_len,
                         int timeout_ms)
    {
        if (!req || req_len == 0 || !decoded) return false;

        uint8_t encoded[96] = {0};
        uint8_t enc_len = encode_nfcv_1of4(encoded, req, req_len);

        direct_cmd(st25r_cmd::CLEAR_FIFO);
        { uint8_t d = 0; read_reg(st25r_reg::IRQ_MAIN, &d); }  // clear pending IRQ
        usleep(200);

        write_fifo(encoded, enc_len);
        // NUM_TX_BYTES = (full_bytes << 3) | rest_bits = enc_len * 8
        uint16_t ntx = static_cast<uint16_t>(enc_len) * 8;
        write_reg(st25r_reg::NUM_TX_BYTES1, static_cast<uint8_t>((ntx >> 8) & 0x1F));
        write_reg(st25r_reg::NUM_TX_BYTES2, static_cast<uint8_t>(ntx & 0xFF));
        { uint8_t d = 0; read_reg(st25r_reg::IRQ_MAIN, &d); }  // clear IRQ again
        usleep(200);

        direct_cmd(st25r_cmd::TRANSMIT_WITHOUT_CRC);

        // Step 1: wait for TX complete (irq bit 3, txe=0x08)
        uint8_t irq = 0;
        {
            const auto deadline = std::chrono::steady_clock::now() +
                                  std::chrono::milliseconds(20);
            while (std::chrono::steady_clock::now() < deadline) {
                if (!read_reg(st25r_reg::IRQ_MAIN, &irq)) return false;
                if (irq & 0x08) break;
                usleep(200);
            }
            if (!(irq & 0x08)) return false;
        }

        // Step 2: wait for RX complete or collision (irq bit 4/2, rxe=0x10, col=0x04)
        {
            const auto deadline = std::chrono::steady_clock::now() +
                                  std::chrono::milliseconds(timeout_ms);
            while (std::chrono::steady_clock::now() < deadline) {
                if (!read_reg(st25r_reg::IRQ_MAIN, &irq)) return false;
                if (irq & (0x10 | 0x04)) break;
                usleep(500);
            }
            if (!(irq & 0x10)) return false;  // no RX complete
        }

        // Step 3: read FIFO
        size_t got = 0;
        uint8_t raw[96] = {0};
        if (!read_fifo(raw, sizeof(raw), &got) || got < 3) return false;

        uint8_t out_len = 0;
        if (!decode_vicc_manchester(raw, (uint8_t)got, decoded, out_len)) return false;
        decoded_len = out_len;
        return true;
    }

    // Scan ISO15693 card via inventory, optionally dump all blocks.
    struct Iso15Info { uint16_t block_count=64; uint8_t block_bytes=4;
                       std::string dsfid, afi, ic_ref; };
    bool scan_and_dump_iso15693(I2cCardInfo *out_info,
                                std::vector<std::vector<uint8_t>> *out_blocks,
                                std::string *error,
                                Iso15Info *iso15 = nullptr)
    {
#if defined(__linux__)
        if (fd_ < 0) {
            if (error) *error = "SPI device not open";
            return false;
        }

        if (!configure_nfcv()) {
            if (error) *error = "ISO15693 init failed";
            return false;
        }

        // Inventory
        uint8_t inv_req[3] = {0x26, 0x01, 0x00};
        uint8_t inv_dec[48] = {0};
        uint8_t inv_len = 0;
        if (!nfcv_transceive(inv_req, 3, inv_dec, inv_len, 80) || inv_len < 10) {
            restore_iso14443a();
            if (error) *error = "ISO15693 inventory failed";
            return false;
        }

        // Extract UID (LSB first from response)
        uint8_t uid_lsb[8];
        for (size_t i = 0; i < 8; ++i) uid_lsb[i] = inv_dec[2 + i];

        char uid_hex[17];
        for (int i = 7; i >= 0; --i)
            std::snprintf(uid_hex + (7 - i) * 2, 3, "%02X", uid_lsb[i]);
        uid_hex[16] = '\0';

        // Get system info for block count, DSFID, AFI
        uint16_t block_count = 64;
        uint8_t block_bytes = 4;
        std::string dsfid_hex = "00", afi_hex = "00", ic_ref_hex;
        uint8_t sys_info_flags = 0, sys_resp_len = 0;
        uint8_t sys_dec_first[16] = {0};
        {
            uint8_t sys_req[10] = {0x22, 0x2B};
            for (size_t i = 0; i < 8; ++i) sys_req[2 + i] = uid_lsb[i];
            uint8_t sys_dec[64] = {0};
            uint8_t sys_len = 0;
            bool sys_ok = nfcv_transceive(sys_req, sizeof(sys_req), sys_dec, sys_len, 100);
            sys_resp_len = sys_len;
            if (sys_ok && sys_len >= 10 && (sys_dec[0] & 0x01) == 0) {
                sys_info_flags = sys_dec[1];
                size_t idx = 2 + 8;
                auto hex2 = [](uint8_t v) {
                    char buf[3];
                    std::snprintf(buf, sizeof(buf), "%02X", v);
                    return std::string(buf);
                };
                if ((sys_info_flags & 0x01) && idx < sys_len) dsfid_hex = hex2(sys_dec[idx++]);
                if ((sys_info_flags & 0x02) && idx < sys_len) afi_hex = hex2(sys_dec[idx++]);
                if ((sys_info_flags & 0x04) && idx + 1 < sys_len) {
                    block_count = static_cast<uint16_t>(sys_dec[idx++]) + 1;
                    block_bytes = static_cast<uint8_t>(sys_dec[idx++] & 0x1F) + 1;
                }
                if ((sys_info_flags & 0x08) && idx < sys_len) ic_ref_hex = hex2(sys_dec[idx++]);
            }
            block_count = std::min<uint16_t>(block_count, 256);
            // Capture first 16 bytes for debug
            for (uint8_t i = 0; i < std::min(sys_len, uint8_t(16)); ++i)
                sys_dec_first[i] = sys_dec[i];
        }

        if (iso15) {
            iso15->block_count = block_count;
            iso15->block_bytes = block_bytes;
            iso15->dsfid = dsfid_hex;
            iso15->afi = afi_hex;
            iso15->ic_ref = ic_ref_hex;
        }

        if (out_info) {
            out_info->valid = true;
            out_info->uid = uid_hex;
            out_info->protocol = "ISO15693";
            out_info->sak_hex = "";
            out_info->atqa_hex = "";
            std::string detail = "ISO15693 DSFID:" + dsfid_hex + " AFI:" + afi_hex;
            if (!ic_ref_hex.empty()) detail += " IC_REF:" + ic_ref_hex;
            detail += " Blk:" + std::to_string(block_count) + " Bsz:" + std::to_string(block_bytes);
            out_info->detail = detail;
        }

        if (!out_blocks) {
            restore_iso14443a();
            return true;
        }

        out_blocks->clear();
        int consec_fails = 0;
        for (uint16_t block = 0; block < block_count; ++block) {
            uint8_t req[11] = {0x22, 0x20};
            for (size_t i = 0; i < 8; ++i) req[2 + i] = uid_lsb[i];
            req[10] = static_cast<uint8_t>(block & 0xFF);

            uint8_t dec[64] = {0};
            uint8_t dec_len = 0;
            bool ok = nfcv_transceive(req, sizeof(req), dec, dec_len, 80);
            // Retry once on transient failure
            if (!ok || dec_len < 2) {
                usleep(2000);
                ok = nfcv_transceive(req, sizeof(req), dec, dec_len, 80);
            }
            if (!ok || dec_len < 2) {
                ++consec_fails;
                if (block == 0 || consec_fails >= 3) {
                    if (block == 0) restore_iso14443a();
                    if (error && block > 0) *error = "ISO15693 read block failed mid-dump";
                    break;
                }
                // Fill with zeros and continue
                out_blocks->push_back(std::vector<uint8_t>(block_bytes, 0x00));
                continue;
            }
            consec_fails = 0;
            if (dec[0] & 0x01) {
                if (block == 0) {
                    restore_iso14443a();
                    if (error) {
                        char msg[48];
                        std::snprintf(msg, sizeof(msg), "ISO15693 error 0x%02X", dec_len > 1 ? dec[1] : 0xFF);
                        *error = msg;
                    }
                    return false;
                }
                break;
            }

            std::vector<uint8_t> block_data(dec + 1, dec + dec_len);
            out_blocks->push_back(std::move(block_data));
            usleep(1000);  // small gap between blocks
        }

        restore_iso14443a();
        if (out_blocks->empty()) {
            if (error) *error = "ISO15693 dump empty";
            return false;
        }
        return true;
#else
        if (error) *error = "SPI not supported";
        return false;
#endif
    }

public:
    // Reference: ST25R3916 datasheet §11 (Passive target mode)
    // Note: no slot concept – the chip emulates exactly one card identity.

    // Write PT Memory A via the SPI direct opcode 0xA0 (15 bytes for NFC-A).
    // Layout: uid[0..6], padding[0..4], atqa[lo,hi], sak_cl1, sak_cl2, sak.
    bool write_pt_memory_a(const uint8_t *data, uint8_t len)
    {
#if defined(__linux__)
        if (len > 15) len = 15;
        // ST25R3916 PT Memory A load operation.
        uint8_t tx[16] = {0};
        uint8_t rx[16] = {0};
        tx[0] = 0xA0;
        std::memcpy(tx + 1, data, len);
        return spi_transfer(tx, rx, static_cast<size_t>(len) + 1);
#else
        return false;
#endif
    }

    // Read all four IRQ registers and return as a 32-bit value:
    //   bits [7:0]   = IRQ_MAIN (0x1A)
    //   bits [15:8]  = IRQ_TIMER_NFC (0x1B)
    //   bits [23:16] = IRQ_ERR_WUP (0x1C)
    //   bits [31:24] = IRQ_PTA (0x1D)
    bool read_irq32(uint32_t *out)
    {
#if defined(__linux__)
        uint8_t main_irq = 0, timer_irq = 0, err_irq = 0, pta_irq = 0;
        if (!read_reg(st25r_reg::IRQ_MAIN,      &main_irq))  return false;
        if (!read_reg(st25r_reg::IRQ_TIMER_NFC, &timer_irq)) return false;
        if (!read_reg(st25r_reg::IRQ_ERR_WUP,   &err_irq))   return false;
        if (!read_reg(st25r_reg::IRQ_TARGET,    &pta_irq))   return false;
        if (out) *out = (static_cast<uint32_t>(pta_irq)   << 24) |
                        (static_cast<uint32_t>(err_irq)   << 16) |
                        (static_cast<uint32_t>(timer_irq) <<  8) |
                         static_cast<uint32_t>(main_irq);
        return true;
#else
        return false;
#endif
    }

    bool listener_set_mode(uint8_t mode)
    {
#if defined(__linux__)
        return write_reg(st25r_reg::MODE, mode);
#else
        (void)mode;
        return false;
#endif
    }

    bool listener_set_state(ListenerState new_state)
    {
#if defined(__linux__)
        // MODE values aligned with RFAL listener flow:
        // 0xC8: POWER_OFF/IDLE (target NFC-A with bitrate detection)
        // 0xC8: IDLE      (target NFC-A with bitrate detection)
        // 0x88: READY/ACTIVE NFC-A
        constexpr uint8_t kModePowerOff = 0xC8;
        constexpr uint8_t kModeIdle     = 0xC8;
        constexpr uint8_t kModeListenA  = 0x88;

        switch (new_state) {
            case ListenerState::PowerOff:
                if (!direct_cmd(st25r_cmd::STOP)) return false;
                if (!listener_set_mode(kModePowerOff)) return false;  // MODE must be set first
                // en (0x80) keeps oscillator on; en_fd (0x02) enables field detection.
                // No GOTO_SENSE: field detection via en_fd is passive/hardware-driven.
                if (!write_reg(st25r_reg::OP_CONTROL, 0x82)) return false;
                if (!modify_reg_bits(st25r_reg::PASSIVE_TARGET, 0x00, 0x01)) return false;
                if (!write_reg(st25r_reg::IRQ_MASK_MAIN, 0x5F)) return false;
                break;

            case ListenerState::Idle:
                if (!listener_set_mode(kModeIdle)) return false;  // set MODE before GOTO_SENSE
                // en (0x80) + rx_en (0x40) + en_fd (0x02) for bitrate detection.
                if (!write_reg(st25r_reg::OP_CONTROL, 0xC2)) return false;
                if (!modify_reg_bits(st25r_reg::PASSIVE_TARGET, 0x00, 0x01)) return false;
                if (!direct_cmd(st25r_cmd::GOTO_SENSE)) return false;  // start bitrate detection
                if (!write_reg(st25r_reg::IRQ_MASK_MAIN, 0x5F)) return false;
                (void)direct_cmd(st25r_cmd::CLEAR_FIFO);
                (void)direct_cmd(st25r_cmd::UNMASK_RECEIVE_DATA);
                break;

            case ListenerState::ReadyA:
            case ListenerState::ReadyAx: {
                if (!listener_set_mode(kModeListenA)) return false;
                if (listener_br_detected_ <= 0x02) {
                    const uint8_t br = static_cast<uint8_t>((listener_br_detected_ << 4) | listener_br_detected_);
                    if (!write_reg(st25r_reg::BIT_RATE, br)) return false;
                }
                if (!modify_reg_bits(st25r_reg::PASSIVE_TARGET, 0x00, 0x01)) return false;
                if (!write_reg(st25r_reg::IRQ_MASK_MAIN, 0x5F)) return false;
                (void)direct_cmd(st25r_cmd::CLEAR_FIFO);
                (void)direct_cmd(st25r_cmd::UNMASK_RECEIVE_DATA);
                break;
            }

            case ListenerState::ActiveA:
            case ListenerState::ActiveAx:
                if (!listener_set_mode(kModeListenA)) return false;
                // Keep tx_en cleared in active listen mode; transmit commands
                // assert TX as needed and this matches the proven I2C flow.
                if (!write_reg(st25r_reg::OP_CONTROL, 0xC2)) return false;
                if (!modify_reg_bits(st25r_reg::PASSIVE_TARGET, 0x01, 0x00)) return false;
                if (!write_reg(st25r_reg::IRQ_MASK_MAIN, 0xEF)) return false; // unmask RXE (bit4=0)
                (void)direct_cmd(st25r_cmd::CLEAR_FIFO);
                (void)direct_cmd(st25r_cmd::UNMASK_RECEIVE_DATA);
                break;

            case ListenerState::Off:
                break;
        }

        listener_state_ = new_state;
        return true;
#else
        (void)new_state;
        return false;
#endif
    }

    // Start passive-target (listener) mode for NFC-A.
    // uid:  4 or 7 bytes. atqa: 2 bytes (little-endian). sak: SELECT response.
    // After this call, poll_listener_frame() will block until a frame arrives.
    bool start_listener_a(const std::vector<uint8_t> &uid, uint16_t atqa, uint8_t sak,
                          std::string *error = nullptr)
    {
#if defined(__linux__)
        if (fd_ < 0) { if (error) *error = "SPI not open"; return false; }
        const uint8_t uid_len = static_cast<uint8_t>(uid.size());
        if (uid_len != 4 && uid_len != 7) {
            if (error) *error = "UID must be 4 or 7 bytes";
            return false;
        }

        auto fail = [&](const char *msg) -> bool {
            if (error) *error = msg;
            return false;
        };
        auto write_checked = [&](uint8_t reg, uint8_t value, const char *msg) -> bool {
            if (!write_reg(reg, value)) return fail(msg);
            return true;
        };
        auto change_bits = [&](uint8_t reg, uint8_t set_mask, uint8_t clear_mask,
                               const char *msg) -> bool {
            if (!modify_reg_bits(reg, set_mask, clear_mask)) return fail(msg);
            return true;
        };

        // Binary-search checkpoint: verify SPI state before stop_listener/init_chip.
        {
            uint8_t ic_enter = 0;
            read_reg(st25r_reg::IC_IDENTITY, &ic_enter);
            uint8_t tx2[2] = {0x7F, 0x00};
            uint8_t rx2[2] = {0x00, 0x00};
            const bool ok2 = spi_transfer(tx2, rx2, sizeof(tx2));
            uint8_t tx3[3] = {0x7F, 0x00, 0x00};
            uint8_t rx3[3] = {0x00, 0x00, 0x00};
            const bool ok3 = spi_transfer(tx3, rx3, sizeof(tx3));
            fprintf(stderr,
                    "[NFC-SPI] enter IC=%02X dummy=%u raw2_ok=%u [%02X %02X] raw3_ok=%u [%02X %02X %02X]\n",
                    ic_enter,
                    read_reg_with_dummy_ ? 1u : 0u,
                    ok2 ? 1u : 0u,
                    rx2[0], rx2[1],
                    ok3 ? 1u : 0u,
                    rx3[0], rx3[1], rx3[2]);
            fflush(stderr);

            // Auto-recover path: if MISO is stuck-high before listener start,
            // pulse RST and re-init the chip once.
            if (ic_enter == 0xFF) {
                fprintf(stderr, "[NFC-SPI] recover: IC=FF before start, pulsing RST\n");
                fflush(stderr);
                configure_st25r_control_lines(true);
                sleep_ms(5);
                init_chip();
                uint8_t ic_after = 0;
                read_reg(st25r_reg::IC_IDENTITY, &ic_after);
                fprintf(stderr, "[NFC-SPI] recover: IC after reset=%02X\n", ic_after);
                fflush(stderr);
                if (ic_after == 0xFF) {
                    return fail("SPI stuck high (IC=FF) before listener start");
                }
            }
        }

        stop_listener();

        // Baseline check: verify SPI is alive after stop_listener/init_chip.
        {
            uint8_t ic_base = 0;
            read_reg(st25r_reg::IC_IDENTITY, &ic_base);
            fprintf(stderr, "[NFC-SPI] baseline IC=%02X\n", ic_base);
            fflush(stderr);
        }

        if (!direct_cmd(st25r_cmd::ADJUST_REGULATORS)) {
            return fail("adjust regulators failed");
        }
        sleep_ms(5);

        // ── 1. Build PT Memory A (15 bytes) ───────────────────────────────
        // Match the I2C listener layout proven against M5Unit-NFC defaults.
        // Format: uid[0..6], pad[7..9], atqa_lo, atqa_hi, sak_cl1, sak_cl2, sak
        uint8_t pt[15] = {0};
        for (uint8_t i = 0; i < uid_len; ++i) pt[i] = uid[i];
        pt[10] = static_cast<uint8_t>(atqa & 0xFF);
        pt[11] = static_cast<uint8_t>((atqa >> 8) & 0xFF);
        pt[12] = (uid_len == 4)
                 ? static_cast<uint8_t>(sak & static_cast<uint8_t>(~0x04))
                 : static_cast<uint8_t>(sak | 0x04);
        pt[13] = static_cast<uint8_t>(sak & static_cast<uint8_t>(~0x04));
        pt[14] = static_cast<uint8_t>(sak & static_cast<uint8_t>(~0x04));

        // Disable all auto responses first, then state machine enables A as needed.
        if (!write_checked(st25r_reg::PASSIVE_TARGET, 0x5C, "PASSIVE_TARGET setup failed")) {
            return false;
        }
        if (!write_checked(st25r_reg::FIELD_THRES_ACTV, 0x13, "FIELD_THRES_ACTV setup failed")) {
            return false;
        }
        if (!write_checked(st25r_reg::FIELD_THRES_DEACTV, 0x02, "FIELD_THRES_DEACTV setup failed")) {
            return false;
        }
        if (!write_checked(st25r_reg::PT_MOD, 0x5F, "PT_MOD setup failed")) {
            return false;
        }
        // en (0x80) must stay set so the oscillator remains active for field detection.
        // en_fd (0x02) enables external field detection (EON/EOF interrupts).
        if (!write_checked(st25r_reg::OP_CONTROL, 0x82, "OP_CONTROL setup failed")) {
            return false;
        }
        // Check: is SPI still alive after enabling oscillator?
        {
            uint8_t ic_osc = 0;
            read_reg(st25r_reg::IC_IDENTITY, &ic_osc);
            fprintf(stderr, "[NFC-SPI] post-osc IC=%02X\n", ic_osc);
            fflush(stderr);
        }
        if (!change_bits(st25r_reg::TIMER_EMV_CONTROL, 0x00, 0xE0, "TIMER_EMV_CONTROL setup failed")) {
            return false;
        }
        if (!change_bits(st25r_reg::TIMER_EMV_CONTROL, 0x08, 0x00, "TIMER_EMV_CONTROL setup failed")) {
            return false;
        }
        if (!write_checked(st25r_reg::MASK_RX_TIMER, 0x04, "MASK_RX_TIMER setup failed")) {
            return false;
        }
        if (!change_bits(st25r_reg::ISO14443A_NFC, 0x00, 0xE0, "ISO14443A_NFC setup failed")) {
            return false;
        }
        // Align with the proven listener configuration used by NfcUnit path.
        (void)write_spaceb(0x05, 0x40);
        (void)write_reg(st25r_reg::ANT_TUNE_A, 0x00);
        (void)write_reg(st25r_reg::ANT_TUNE_B, 0xFF);
        (void)write_spaceb(0x30, 0x00);
        (void)write_spaceb(0x31, 0x00);
        (void)write_spaceb(0x32, 0x00);
        (void)write_spaceb(0x33, 0x00);

        // ── 2. AUX: uid_7 bit = 0x10 for 7-byte UID, 0x00 for 4-byte ─────
        // Keep no_crc_rx(0x80) enabled, aligned with the proven I2C listener
        // enter-off/enter-idle sequence.
        uint8_t aux_val = 0;
        if (!read_reg(st25r_reg::AUX, &aux_val)) {
            return fail("AUX read failed");
        }
        aux_val = static_cast<uint8_t>((aux_val & 0x4F) |
                                       (uid_len == 7 ? 0x10 : 0x00) |
                                       0x80);
        if (!write_reg(st25r_reg::AUX, aux_val)) {
            return fail("AUX write failed");
        }
        sleep_ms(5);

        if (!write_pt_memory_a(pt, 15)) {
            return fail("PT memory A write failed");
        }
        sleep_ms(2);

        // ── 7. Enable listener IRQs; mask everything else ─────────────────
        // MAIN: OSC|RXS, TIMER: EON|EOF|NFCT,
        // ERR: CRC|PAR|ERR2|ERR1, TARGET: RXE_PTA|WU_AX|WU_A.
        if (!write_checked(st25r_reg::IRQ_MASK_MAIN, 0x5F, "IRQ_MASK_MAIN setup failed")) {
            return false;
        }
        if (!write_checked(st25r_reg::IRQ_MASK_TIMER_NFC, 0xE6, "IRQ_MASK_TIMER_NFC setup failed")) {
            return false;
        }
        if (!write_checked(st25r_reg::IRQ_MASK_ERR_WUP, 0x0F, "IRQ_MASK_ERR_WUP setup failed")) {
            return false;
        }
        if (!write_checked(st25r_reg::IRQ_MASK_TARGET, 0xEC, "IRQ_MASK_TARGET setup failed")) {
            return false;
        }

        // Clear any latched IRQs
        uint32_t dummy = 0;
        if (!read_irq32(&dummy)) {
            return fail("IRQ clear failed");
        }

        // Binary-search checkpoint: verify SPI still alive before listener_set_state.
        {
            uint8_t ic_pre = 0;
            read_reg(st25r_reg::IC_IDENTITY, &ic_pre);
            uint8_t op_pre = 0;
            read_reg(st25r_reg::OP_CONTROL, &op_pre);
            fprintf(stderr, "[NFC-SPI] pre-state IC=%02X OP=%02X\n", ic_pre, op_pre);
            fflush(stderr);
        }

        listener_active_ = true;
        listener_br_detected_ = 0xFF;
        listener_keep_auto_collision_ = false;
        if (!listener_set_state(ListenerState::PowerOff)) {
            listener_active_ = false;
            listener_state_ = ListenerState::Off;
            return fail("listener state init failed");
        }
        // Verify key registers after init
        {
            uint8_t op = 0, mode = 0, mask_t = 0, mask_n = 0, ic = 0;
            read_reg(st25r_reg::OP_CONTROL, &op);
            read_reg(st25r_reg::MODE, &mode);
            read_reg(st25r_reg::IRQ_MASK_TIMER_NFC, &mask_n);
            read_reg(st25r_reg::IRQ_MASK_TARGET, &mask_t);
            read_reg(st25r_reg::IC_IDENTITY, &ic);
            fprintf(stderr,
                "[NFC-SPI] listener started: OP_CTRL=%02X MODE=%02X"
                " MASK_TIMER=%02X MASK_TARGET=%02X IC=%02X\n",
                op, mode, mask_n, mask_t, ic);
            fflush(stderr);
        }
        return true;
#else
        if (error) *error = "SPI not supported";
        return false;
#endif
    }

    // Stop passive-target mode and return to initiator configuration.
    void stop_listener()
    {
#if defined(__linux__)
        if (fd_ < 0) return;
        // Avoid issuing STOP/init when listener mode is not active.
        // Some boards can wedge SPI if we repeatedly STOP from initiator state.
        if (!listener_active_) return;
        direct_cmd(st25r_cmd::STOP);
        // Restore initiator registers
        init_chip();
        listener_active_ = false;
        listener_br_detected_ = 0xFF;
        listener_state_  = ListenerState::Off;
#endif
    }

    bool listener_active() const
    {
#if defined(__linux__)
        return listener_active_;
#else
        return false;
#endif
    }

    // Wait for an incoming NFC frame in passive-target mode.
    // On success, returns the raw frame bytes in 'frame'.
    // Returns false on timeout or error.
    bool poll_listener_frame(std::vector<uint8_t> &frame, int timeout_ms = 100)
    {
#if defined(__linux__)
        if (fd_ < 0 || !listener_active_) return false;

        auto set_state_safe = [&](ListenerState st) -> bool {
            if (listener_state_ == st) return true;
            return listener_set_state(st);
        };

        auto decode_detected_br = [&]() {
            uint8_t br = 0;
            if (!read_reg(st25r_reg::NFCIP1_BIT_RATE, &br)) return;
            br = static_cast<uint8_t>((br >> 4) & 0x03);
            if (br > 0x02) br = 0x02;
            listener_br_detected_ = br;
        };

        auto read_pta_state = [&]() -> uint8_t {
            uint8_t pta_status = 0;
            if (!read_reg(st25r_reg::PASSIVE_TARGET_STATUS, &pta_status)) return 0x00;
            return static_cast<uint8_t>(pta_status & 0x0F);
        };

        QuietLog quiet(*this);
        static uint32_t s_poll_seq = 0;
        static bool s_spi_dead_logged = false;
        const auto deadline = std::chrono::steady_clock::now() +
                              std::chrono::milliseconds(timeout_ms);
        while (std::chrono::steady_clock::now() < deadline) {
            uint32_t irq = 0;
            if (!read_irq32(&irq)) { sleep_ms(2); continue; }
            ++s_poll_seq;
            if (irq == 0xFFFFFFFF) {
                // SPI MISO stuck high: chip not driving MISO (SPI dead or chip reset).
                if (!s_spi_dead_logged || (s_poll_seq % 500) == 0) {
                    uint8_t ic = 0;
                    read_reg(st25r_reg::IC_IDENTITY, &ic);
                    fprintf(stderr,
                        "[NFC-SPI] seq=%u SPI-STUCK state=%d IC_ID=%02X\n",
                        s_poll_seq, static_cast<int>(listener_state_), ic);
                    fflush(stderr);
                    s_spi_dead_logged = true;
                }
            } else if (irq != 0 || (s_poll_seq % 500) == 0) {
                // Log any real event (non-zero, non-stuck) and heartbeat every 500.
                fprintf(stderr,
                    "[NFC-SPI] seq=%u state=%d irq=%08X"
                    " main=%02X timer=%02X err=%02X pta=%02X\n",
                    s_poll_seq, static_cast<int>(listener_state_), irq,
                    static_cast<uint8_t>(irq & 0xFF),
                    static_cast<uint8_t>((irq >> 8) & 0xFF),
                    static_cast<uint8_t>((irq >> 16) & 0xFF),
                    static_cast<uint8_t>(irq >> 24));
                fflush(stderr);
                s_spi_dead_logged = false;
            }

            // IRQ_PTA bits (in high byte) ─────────────────────────────────
            const uint8_t pta = static_cast<uint8_t>(irq >> 24);
            // IRQ_TIMER_NFC bits ──────────────────────────────────────────
            const uint8_t timer = static_cast<uint8_t>((irq >> 8) & 0xFF);
            // IRQ_ERR_WUP bits ────────────────────────────────────────────
            const uint8_t err_irq = static_cast<uint8_t>((irq >> 16) & 0xFF);
            // IRQ_MAIN bits ───────────────────────────────────────────────
            const uint8_t main_irq = static_cast<uint8_t>(irq & 0xFF);

            if (listener_state_ == ListenerState::PowerOff) {
                if ((timer & 0x10) != 0) {
                    (void)set_state_safe(ListenerState::Idle);
                }
                sleep_ms(2);
                continue;
            }

            if (listener_state_ == ListenerState::Idle) {
                if ((timer & 0x01) != 0) {
                    decode_detected_br();
                }

                if ((timer & 0x08) != 0) {
                    // Keep listener alive on EOF; do not drop to PowerOff.
                    (void)direct_cmd(st25r_cmd::CLEAR_FIFO);
                    (void)direct_cmd(st25r_cmd::UNMASK_RECEIVE_DATA);
                    sleep_ms(2);
                    continue;
                }

                const bool rxe_main_idle = (main_irq & 0x10) != 0;
                if (rxe_main_idle && listener_br_detected_ != 0xFF) {
                    uint8_t fifo_data[64] = {0};
                    size_t fifo_len = 0;
                    const bool fifo_ok = read_fifo(fifo_data, sizeof(fifo_data), &fifo_len);
                    fprintf(stderr,
                            "[NFC-SPI] idle-main-rxe fifo_ok=%u fifo_len=%zu main=%02X pta=%02X\n",
                            fifo_ok ? 1u : 0u,
                            fifo_len,
                            main_irq,
                            pta);
                    fflush(stderr);
                    (void)direct_cmd(st25r_cmd::CLEAR_FIFO);
                    (void)direct_cmd(st25r_cmd::UNMASK_RECEIVE_DATA);
                }

                if ((pta & 0x10) != 0 && listener_br_detected_ == 0) {
                    if (!listener_keep_auto_collision_) {
                        uint8_t fifo_data[64] = {0};
                        size_t fifo_len = 0;
                        const bool fifo_ok = read_fifo(fifo_data, sizeof(fifo_data), &fifo_len);
                        if (fifo_ok && fifo_len > 0) {
                            if (!set_state_safe(ListenerState::ActiveA)) {
                                listener_active_ = false;
                                listener_state_ = ListenerState::Off;
                                return false;
                            }
                            frame.assign(fifo_data, fifo_data + fifo_len);
                            return true;
                        }
                    }

                    const uint8_t pta_state = read_pta_state();
                    if ((pta_state & 0x0F) > 0x01) {
                        (void)set_state_safe(ListenerState::ReadyA);
                    }
                }
                sleep_ms(2);
                continue;
            }

            if (listener_state_ == ListenerState::ReadyA || listener_state_ == ListenerState::ReadyAx) {
                if ((timer & 0x08) != 0) {
                    (void)direct_cmd(st25r_cmd::CLEAR_FIFO);
                    (void)direct_cmd(st25r_cmd::UNMASK_RECEIVE_DATA);
                    (void)set_state_safe(ListenerState::Idle);
                    sleep_ms(2);
                    continue;
                }

                if ((pta & 0x01) != 0 || (pta & 0x02) != 0 ||
                    ((pta & 0x10) != 0 && !listener_keep_auto_collision_)) {
                    if (!listener_keep_auto_collision_) {
                        if ((pta & 0x02) != 0) (void)set_state_safe(ListenerState::ActiveAx);
                        else (void)set_state_safe(ListenerState::ActiveA);
                    }
                }
                sleep_ms(2);
                continue;
            }

            // Active states: RXE/RXE_PTA carry incoming reader frames.
            const bool rxe_main = (main_irq & 0x10) != 0; // RXE bit4
            const bool rxe_pta  = (pta  & 0x10) != 0;     // RXE_PTA bit4
            const bool state_active = (listener_state_ == ListenerState::ActiveA ||
                                       listener_state_ == ListenerState::ActiveAx);

            if (state_active && ((timer & 0x08) != 0)) {
                (void)set_state_safe(ListenerState::PowerOff);
                sleep_ms(2);
                continue;
            }

            if (state_active && (rxe_main || rxe_pta)) {
                const bool frame_error = ((err_irq & 0x80) != 0) || ((err_irq & 0x10) != 0);
                if (frame_error) {
                    uint8_t fifo_data[64] = {0};
                    size_t fifo_len = 0;
                    const bool fifo_ok = read_fifo(fifo_data, sizeof(fifo_data), &fifo_len);
                    if (fifo_ok && fifo_len > 0) {
                        fprintf(stderr,
                                "[NFC-SPI] active-rxe err=%02X salvage len=%zu\n",
                                err_irq,
                                fifo_len);
                        fflush(stderr);
                        frame.assign(fifo_data, fifo_data + fifo_len);
                        return true;
                    }

                    (void)direct_cmd(st25r_cmd::CLEAR_FIFO);
                    (void)direct_cmd(st25r_cmd::UNMASK_RECEIVE_DATA);
                    (void)set_state_safe(ListenerState::Idle);
                    sleep_ms(2);
                    continue;
                }

                uint8_t fifo_data[64] = {0};
                size_t  fifo_len = 0;
                const bool fifo_ok = read_fifo(fifo_data, sizeof(fifo_data), &fifo_len);
                fprintf(stderr,
                        "[NFC-SPI] active-rxe fifo_ok=%u fifo_len=%zu main=%02X pta=%02X\n",
                        fifo_ok ? 1u : 0u,
                        fifo_len,
                        main_irq,
                        pta);
                fflush(stderr);
                if (fifo_ok && fifo_len > 0) {
                    frame.assign(fifo_data, fifo_data + fifo_len);
                    return true;
                }
            }

            sleep_ms(2);
        }
        return false;
#else
        return false;
#endif
    }

    // Send a response frame from the passive target.
    bool send_listener_anticollision_frame(const uint8_t *tx, uint8_t tx_len)
    {
#if defined(__linux__)
        const bool state_active = (listener_state_ == ListenerState::ActiveA ||
                                   listener_state_ == ListenerState::ActiveAx);
        if (fd_ < 0 || !listener_active_ || !state_active || tx_len != 5) return false;

        uint8_t iso_prev = 0;
        const bool iso_prev_ok = read_reg(st25r_reg::ISO14443A_NFC, &iso_prev);

        if (iso_prev_ok) {
            // Force antcl framing for CL1/CL2 response (UID/BCC payload).
            const uint8_t iso_tx = static_cast<uint8_t>((iso_prev & static_cast<uint8_t>(~0x01)) | 0x01);
            (void)write_reg(st25r_reg::ISO14443A_NFC, iso_tx);
        }

        (void)direct_cmd(st25r_cmd::CLEAR_FIFO);
        write_fifo(tx, tx_len);

        const uint16_t nbits = static_cast<uint16_t>(tx_len) * 8;
        write_reg(st25r_reg::NUM_TX_BYTES1, static_cast<uint8_t>((nbits >> 8) & 0x01));
        write_reg(st25r_reg::NUM_TX_BYTES2, static_cast<uint8_t>(nbits & 0xFF));

        (void)direct_cmd(st25r_cmd::TRANSMIT_WITHOUT_CRC);

        for (int i = 0; i < 40; ++i) {
            uint8_t main_irq = 0;
            if (!read_reg(st25r_reg::IRQ_MAIN, &main_irq)) break;
            if ((main_irq & 0x08) != 0) break; // TXE
            sleep_ms(1);
        }

        if (iso_prev_ok) {
            (void)write_reg(st25r_reg::ISO14443A_NFC, iso_prev);
        }

        (void)direct_cmd(st25r_cmd::UNMASK_RECEIVE_DATA);
        return true;
#else
        (void)tx;
        (void)tx_len;
        return false;
#endif
    }

    bool send_listener_frame(const uint8_t *tx, uint8_t tx_len, bool with_crc = true)
    {
#if defined(__linux__)
        const bool state_active = (listener_state_ == ListenerState::ActiveA ||
                                   listener_state_ == ListenerState::ActiveAx);
        if (fd_ < 0 || !listener_active_ || !state_active || tx_len == 0) return false;

        const bool antcl_frame = (!with_crc && tx_len == 5);
        if (antcl_frame) {
            return send_listener_anticollision_frame(tx, tx_len);
        }

        direct_cmd(st25r_cmd::CLEAR_FIFO);
        write_fifo(tx, tx_len);
        const uint16_t nbits = static_cast<uint16_t>(tx_len) * 8;
        write_reg(st25r_reg::NUM_TX_BYTES1, static_cast<uint8_t>((nbits >> 8) & 0x01));
        write_reg(st25r_reg::NUM_TX_BYTES2, static_cast<uint8_t>(nbits & 0xFF));
        if (with_crc) {
            direct_cmd(st25r_cmd::TRANSMIT_WITH_CRC);
        } else {
            direct_cmd(st25r_cmd::TRANSMIT_WITHOUT_CRC);
        }

        // Wait briefly for TXE to avoid racing into the next RX poll cycle.
        // In listener mode this improves short-frame response stability.
        for (int i = 0; i < 40; ++i) {
            uint8_t main_irq = 0;
            if (!read_reg(st25r_reg::IRQ_MAIN, &main_irq)) break;
            if ((main_irq & 0x08) != 0) break; // TXE
            sleep_ms(1);
        }

        (void)direct_cmd(st25r_cmd::UNMASK_RECEIVE_DATA);
        return true;
#else
        return false;
#endif
    }

#endif

    // ========================================================================
    // MIFARE Classic crypto1 key-authentication dump (ported from the I2C
    // ST25R3916 driver so the SPI NFC CAP can read standard, non-magic MFC
    // cards with known/default keys). Transport primitives are mapped onto the
    // SPI register/FIFO helpers via thin adapters below.
    // ========================================================================

    static constexpr uint8_t ST25R_IRQ_MAIN_RXS      = 0x20;
    static constexpr uint8_t ST25R_IRQ_MAIN_RXE      = 0x10;
    static constexpr uint8_t ST25R_IRQ_MAIN_TXE      = 0x08;
    static constexpr uint8_t ST25R_IRQ_MAIN_COL      = 0x04;
    static constexpr uint8_t ST25R_IRQ_TIMER_NFC_NRE = 0x40;

    struct St25rIrqStatus {
        uint8_t main = 0;
        uint8_t timer_nfc = 0;
        uint8_t error_wup = 0;
        uint8_t target = 0;
    };

    // ── Transport adapters: I2C-driver primitive names → SPI helpers ──────────
    bool st25r_write_reg(uint8_t reg, uint8_t val) { return write_reg(reg, val); }
    bool st25r_read_reg(uint8_t reg, uint8_t &val) { return read_reg(reg, &val); }

    // The I2C driver issues ST25R direct commands as the full 0xC0|cmd byte;
    // the SPI direct_cmd() ORs 0xC0 internally, so strip it back to 6 bits.
    bool mfc_direct_cmd(uint8_t full_cmd) { return direct_cmd(full_cmd & 0x3F); }

    bool st25r_fifo_write(const uint8_t *data, uint8_t len) { return write_fifo(data, len); }

    // Fixed-length FIFO read (ST25R SPI OP_READ_FIFO = 0x9F + len dummy bytes).
    bool st25r_fifo_read(uint8_t *data, uint8_t len)
    {
        if (len == 0) return true;
        std::vector<uint8_t> tx(static_cast<size_t>(len) + 1, 0);
        std::vector<uint8_t> rx(static_cast<size_t>(len) + 1, 0);
        tx[0] = ST25R_SPI_CMD_FIFO_READ;
        if (!spi_transfer(tx.data(), rx.data(), tx.size())) return false;
        std::memcpy(data, rx.data() + 1, len);
        return true;
    }

    void st25r_set_ntx(uint16_t bytes_count, uint8_t last_bits = 0)
    {
        const uint16_t v = static_cast<uint16_t>(((bytes_count & 0x1FF) << 3) | (last_bits & 0x07));
        st25r_write_reg(0x22, static_cast<uint8_t>((v >> 8) & 0xFF));
        st25r_write_reg(0x23, static_cast<uint8_t>(v & 0xFF));
    }

    void delay_ms(int ms) { sleep_ms(ms); }
    class FibonacciLFSRRight32 {
    public:
        explicit FibonacciLFSRRight32(uint32_t seed) : state_(seed) {}

        bool step()
        {
            const bool out = (state_ & 0x1U) != 0;
            const bool fb = (((state_ >> 16) ^ (state_ >> 18) ^ (state_ >> 19) ^ (state_ >> 21)) & 0x1U) != 0;
            state_ = (state_ >> 1) | (static_cast<uint32_t>(fb) << 31);
            return out;
        }

        uint32_t next32()
        {
            uint32_t v = 0;
            for (uint32_t i = 0; i < 32; ++i) {
                v |= (static_cast<uint32_t>(step()) << i);
            }
            return v;
        }

    private:
        uint32_t state_ = 0;
    };

    class Crypto1Local {
    public:
        void init(uint64_t key48)
        {
            odd_ = 0U;
            even_ = 0U;

            for (int bit = 47; bit > 0; bit -= 2) {
                odd_ = (odd_ << 1) | static_cast<uint32_t>((key48 >> (((bit - 1) ^ 7))) & 0x01ULL);
                even_ = (even_ << 1) | static_cast<uint32_t>((key48 >> ((bit ^ 7))) & 0x01ULL);
            }
        }

        uint32_t inject(uint32_t uid, uint32_t nt, bool encrypted = false)
        {
            return step32(uid ^ nt, encrypted);
        }

        bool step_with(bool in, bool enc = false)
        {
            const uint8_t out_bit = filter();
            uint32_t feedback = enc ? static_cast<uint32_t>(out_bit) : 0U;

            feedback ^= in ? 1U : 0U;
            feedback ^= (odd_ & 0x0029CE5CU);
            feedback ^= (even_ & 0x00870804U);

            even_ = ((even_ << 1) & 0x00FFFFFFU) | evenparity32(feedback);

            const uint32_t previous_odd = odd_;
            odd_ = even_;
            even_ = previous_odd;

            return out_bit != 0;
        }

        uint8_t step8(uint8_t in, bool enc = false, uint8_t *last_ks_bit = nullptr)
        {
            uint8_t v = 0U;
            for (uint8_t bit = 0U; bit < 8U; ++bit) {
                v |= static_cast<uint8_t>(step_with(((in >> bit) & 0x01U) != 0U, enc)) << bit;
            }
            if (last_ks_bit) *last_ks_bit = parity_keystream_bit();
            return v;
        }

        uint8_t parity_keystream_bit() const
        {
            return filter();
        }

        uint32_t step32(uint32_t in, bool enc = false)
        {
            uint32_t out = 0U;
            for (uint8_t bit = 0U; bit < 32U; ++bit) {
                out |= static_cast<uint32_t>(step_with(crypto_big_endian_bit(in, bit) != 0U, enc)) << (bit ^ 24U);
            }
            return out;
        }

        static uint8_t oddparity8(uint8_t x)
        {
            return static_cast<uint8_t>(!__builtin_parity(static_cast<unsigned int>(x)));
        }

        uint8_t encrypt_nr_ar(uint8_t out[8], uint32_t nr, uint32_t ar)
        {
            uint8_t parity = 0;
            for (uint_fast8_t i = 0; i < 4; ++i) {
                const uint8_t v = static_cast<uint8_t>((nr >> ((i ^ 0x03U) << 3)) & 0xFFU);
                out[i] = static_cast<uint8_t>(step8(v, false) ^ v);
                parity |= static_cast<uint8_t>((parity_keystream_bit() ^ oddparity8(v)) & 0x01U) << i;
            }
            for (uint_fast8_t pos = 4; pos < 8; ++pos) {
                const uint8_t i = static_cast<uint8_t>(pos - 4);
                const uint8_t v = static_cast<uint8_t>((ar >> (i << 3)) & 0xFFU);
                out[pos] = static_cast<uint8_t>(step8(v, false) ^ v);
                parity |= static_cast<uint8_t>((parity_keystream_bit() ^ oddparity8(v)) & 0x01U) << pos;
            }
            return parity;
        }

        uint32_t encrypt_stream(uint8_t *out, const uint8_t *in, uint8_t len)
        {
            uint32_t parity = 0;
            for (uint_fast8_t i = 0; i < len; ++i) {
                out[i] = static_cast<uint8_t>(in[i] ^ step8(0x00, false));
                parity |= static_cast<uint32_t>((parity_keystream_bit() ^ oddparity8(in[i])) & 1U) << i;
            }
            return parity;
        }

    private:
        static uint8_t evenparity32(uint32_t value)
        {
            return static_cast<uint8_t>(__builtin_parity(value));
        }

        static uint8_t crypto_big_endian_bit(uint32_t value, uint8_t bit)
        {
            return static_cast<uint8_t>((value >> (bit ^ 24U)) & 0x01U);
        }

        uint8_t filter() const
        {
            uint32_t f = 0U;
            f |= (0x000F22C0U >> (odd_ & 0x0FU)) & 0x10U;
            f |= (0x0006C9C0U >> ((odd_ >> 4U) & 0x0FU)) & 0x08U;
            f |= (0x0003C8B0U >> ((odd_ >> 8U) & 0x0FU)) & 0x04U;
            f |= (0x0001E458U >> ((odd_ >> 12U) & 0x0FU)) & 0x02U;
            f |= (0x0000D938U >> ((odd_ >> 16U) & 0x0FU)) & 0x01U;
            return static_cast<uint8_t>((0xEC57E80AU >> f) & 0x01U);
        }

        uint32_t odd_ = 0U;
        uint32_t even_ = 0U;
    };

    static uint32_t bswap32_local(uint32_t v)
    {
        return ((v & 0x000000FFU) << 24) |
               ((v & 0x0000FF00U) << 8) |
               ((v & 0x00FF0000U) >> 8) |
               ((v & 0xFF000000U) >> 24);
    }

    static uint32_t prng_successor_local(uint32_t value, uint32_t steps)
    {
        uint32_t prng = bswap32_local(value);
        while (steps-- != 0U) {
            const uint32_t feedback = ((prng >> 16U) ^ (prng >> 18U) ^ (prng >> 19U) ^ (prng >> 21U)) & 0x01U;
            prng = (prng >> 1U) | (feedback << 31U);
        }
        return bswap32_local(prng);
    }

    static void suc_23(uint32_t nt, uint32_t &suc2, uint32_t &suc3)
    {
        FibonacciLFSRRight32 lfsr(nt);
        lfsr.next32();
        lfsr.next32();
        suc2 = lfsr.next32();
        suc3 = lfsr.next32();
    }

    static uint64_t key_to64(const std::array<uint8_t, 6> &k)
    {
        uint64_t v = 0;
        v |= static_cast<uint64_t>(k[0]) << 40;
        v |= static_cast<uint64_t>(k[1]) << 32;
        v |= static_cast<uint64_t>(k[2]) << 24;
        v |= static_cast<uint64_t>(k[3]) << 16;
        v |= static_cast<uint64_t>(k[4]) << 8;
        v |= static_cast<uint64_t>(k[5]);
        return v;
    }

    static uint32_t array_to32(const uint8_t a[4])
    {
        return (static_cast<uint32_t>(a[0]) << 24) |
               (static_cast<uint32_t>(a[1]) << 16) |
               (static_cast<uint32_t>(a[2]) << 8) |
               (static_cast<uint32_t>(a[3]));
    }

    static void append_parity(uint8_t *out,
                              uint32_t out_len,
                              const uint8_t *in,
                              uint32_t in_len,
                              uint32_t parity)
    {
        if (!out || !in) return;
        const uint32_t required = (in_len * 9 + 7) >> 3;
        if (out_len < required) return;
        std::memset(out, 0, out_len);

        uint32_t bitpos = 0;
        for (uint32_t i = 0; i < in_len; ++i) {
            uint8_t v = in[i];
            for (int k = 0; k < 8; ++k) {
                const uint8_t b = static_cast<uint8_t>((v >> k) & 1U);
                if (b) out[bitpos >> 3] |= static_cast<uint8_t>(1U << (bitpos & 7));
                ++bitpos;
            }
            const uint8_t pb = static_cast<uint8_t>((parity >> i) & 1U);
            if (pb) out[bitpos >> 3] |= static_cast<uint8_t>(1U << (bitpos & 7));
            ++bitpos;
        }
    }

    static bool decode_st25r3916_parity_frame(const uint8_t *encoded,
                                              uint16_t encoded_bits,
                                              uint8_t *out,
                                              uint8_t *parity,
                                              uint16_t max_out,
                                              uint16_t &out_len)
    {
        if (!encoded || !out || !parity) return false;
        const uint16_t bytes = static_cast<uint16_t>(encoded_bits / 9U);
        if (bytes == 0 || bytes > max_out) return false;
        std::memset(out, 0, max_out);
        std::memset(parity, 0, max_out);

        for (uint16_t i = 0; i < bytes; ++i) {
            for (uint16_t bit = 0; bit < 8; ++bit) {
                const uint16_t src_bit = static_cast<uint16_t>(i * 9U + bit);
                const uint8_t b = static_cast<uint8_t>((encoded[src_bit >> 3] >> (src_bit & 7U)) & 0x01U);
                out[i] = static_cast<uint8_t>(out[i] | (b << bit));
            }
            const uint16_t parity_bit = static_cast<uint16_t>(i * 9U + 8U);
            parity[i] = static_cast<uint8_t>((encoded[parity_bit >> 3] >> (parity_bit & 7U)) & 0x01U);
        }
        out_len = bytes;
        return true;
    }
    static int mfc_sector_count_from_sak_tag(uint8_t sak, const std::string &tag_type)
    {
        const uint8_t sak_norm = normalize_mifare_classic_sak(sak);
        if (sak_norm == 0x18 || tag_type.find("4K") != std::string::npos) return 40;
        if (sak == 0x09 || tag_type.find("Mini") != std::string::npos) return 5;
        return 16;
    }

    static uint8_t normalize_mifare_classic_sak(uint8_t sak)
    {
        if (sak == 0x88) return 0x08;
        if (sak == 0x98) return 0x18;
        return sak;
    }

    static bool is_mifare_classic_family_sak(uint8_t sak)
    {
        const uint8_t normalized = normalize_mifare_classic_sak(sak);
        return (normalized == 0x08 || normalized == 0x09 || normalized == 0x18 ||
                normalized == 0x28 || normalized == 0x38 || normalized == 0x1C);
    }

    static int mfc_sector_first_block(int sector)
    {
        return (sector < 32) ? (sector * 4) : (128 + (sector - 32) * 16);
    }

    static int mfc_sector_block_count(int sector)
    {
        return (sector < 32) ? 4 : 16;
    }

    static int mfc_sector_trailer_block(int sector)
    {
        return mfc_sector_first_block(sector) + mfc_sector_block_count(sector) - 1;
    }

    static bool parse_mfc_key_hex12(const std::string &raw, std::array<uint8_t, 6> &out)
    {
        std::string hex;
        hex.reserve(12);
        for (char c : raw) {
            const unsigned char uc = static_cast<unsigned char>(c);
            if (std::isspace(uc)) continue;
            if (!std::isxdigit(uc)) return false;
            hex.push_back(static_cast<char>(std::toupper(uc)));
        }
        if (hex.size() != 12) return false;

        for (size_t i = 0; i < 6; ++i) {
            const std::string pair = hex.substr(i * 2, 2);
            out[i] = static_cast<uint8_t>(std::strtoul(pair.c_str(), nullptr, 16));
        }
        return true;
    }

    static void append_external_mfc_keys(std::vector<std::array<uint8_t, 6>> &keys,
                                         const std::vector<std::string> *external_hex)
    {
        if (!external_hex) return;
        for (const auto &line : *external_hex) {
            std::array<uint8_t, 6> parsed{};
            if (!parse_mfc_key_hex12(line, parsed)) continue;
            if (std::find(keys.begin(), keys.end(), parsed) == keys.end()) {
                keys.push_back(parsed);
            }
        }
    }
    static std::string hex_compact(const uint8_t *data, size_t len)
    {
        std::string out;
        out.reserve(len * 2);
        for (size_t i = 0; i < len; ++i) {
            char h[3];
            std::snprintf(h, sizeof(h), "%02X", data[i]);
            out += h;
        }
        return out;
    }
    uint32_t st25r_ms_to_64fc(int timeout_ms)
    {
        if (timeout_ms <= 0) return 1;
        const uint64_t raw = (static_cast<uint64_t>(timeout_ms) * 13560ULL + 63ULL) / 64ULL;
        return static_cast<uint32_t>(std::min<uint64_t>(raw, 0xFFFFULL));
    }

    void st25r_clear_irq_regs()
    {
        uint8_t dummy = 0;
        st25r_read_reg(0x1A, dummy);
        st25r_read_reg(0x1B, dummy);
        st25r_read_reg(0x1C, dummy);
        st25r_read_reg(0x1D, dummy);
    }

    bool st25r_config_nfca_rx_timers(int timeout_ms)
    {
        // Match the RFAL default NFCA receive path closely enough for magic-card
        // probing: 64/fc steps, NRT tied to the end of TX, tiny MRT.
        if (!st25r_write_reg(0x12, 0x00)) return false;
        if (!st25r_write_reg(0x0F, 0x01)) return false;

        const uint32_t nrt_64fc = st25r_ms_to_64fc(timeout_ms);
        if (!st25r_write_reg(0x10, static_cast<uint8_t>((nrt_64fc >> 8) & 0xFF))) return false;
        if (!st25r_write_reg(0x11, static_cast<uint8_t>(nrt_64fc & 0xFF))) return false;
        return true;
    }

    St25rIrqStatus st25r_read_irq_status(bool include_error = false)
    {
        St25rIrqStatus irq;
        st25r_read_reg(0x1A, irq.main);
        st25r_read_reg(0x1B, irq.timer_nfc);
        if (include_error) st25r_read_reg(0x1C, irq.error_wup);
        return irq;
    }

    bool st25r_wait_for_nfca_rx(St25rIrqStatus &first_irq,
                                St25rIrqStatus &last_irq,
                                int timeout_ms)
    {
        auto start = std::chrono::steady_clock::now();
        bool saw_rxs = false;

        while (true) {
            St25rIrqStatus irq = st25r_read_irq_status(false);
            if (!saw_rxs && (irq.main || irq.timer_nfc)) first_irq = irq;
            if (irq.main & ST25R_IRQ_MAIN_COL) {
                last_irq = irq;
                return false;
            }
            if (!saw_rxs) {
                if ((irq.timer_nfc & ST25R_IRQ_TIMER_NFC_NRE) && !(irq.main & ST25R_IRQ_MAIN_RXS)) {
                    last_irq = irq;
                    return false;
                }
                if (irq.main & (ST25R_IRQ_MAIN_RXS | ST25R_IRQ_MAIN_RXE)) {
                    saw_rxs = true;
                    if (irq.main & ST25R_IRQ_MAIN_RXE) {
                        last_irq = irq;
                        return true;
                    }
                }
            } else {
                if (irq.main & ST25R_IRQ_MAIN_RXE) {
                    last_irq = irq;
                    return true;
                }
                if (irq.timer_nfc & ST25R_IRQ_TIMER_NFC_NRE) {
                    last_irq = irq;
                    return false;
                }
            }

            auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - start).count();
            if (elapsed >= timeout_ms) {
                last_irq = irq;
                return false;
            }
        }
    }

    bool st25r_read_fifo_count(uint16_t &fifo_cnt)
    {
        uint8_t fifo_lo = 0;
        uint8_t fifo_hi = 0;
        if (!st25r_read_reg(0x1E, fifo_lo)) return false;
        if (!st25r_read_reg(0x1F, fifo_hi)) return false;
        fifo_cnt = static_cast<uint16_t>((static_cast<uint16_t>((fifo_hi >> 6) & 0x03) << 8) | fifo_lo);
        return true;
    }

    bool st25r_wait_fifo_after_missed_rxe(uint16_t &fifo_cnt, int window_us = 1800)
    {
        fifo_cnt = 0;
        auto start = std::chrono::steady_clock::now();
        while (true) {
            if (!st25r_read_fifo_count(fifo_cnt)) return false;
            if (fifo_cnt > 0) return true;

            const auto elapsed_us = std::chrono::duration_cast<std::chrono::microseconds>(
                std::chrono::steady_clock::now() - start).count();
            if (elapsed_us >= window_us) return false;
        }
    }

    // Poll IRQ_MAIN (0x1A) until `mask` bits are set or `timeout_ms` expires.
    // Returns the IRQ_MAIN byte (0 on timeout).
    uint8_t st25r_wait_irq(uint8_t mask, int timeout_ms)
    {
        // No sleep between polls: ISO14443A card responses start within ~302µs
        // after TX ends. With delay_ms(1) the RECEIVE command would arrive after
        // the card is already done. Tight I2C polling (~200µs/read) is needed.
        auto start = std::chrono::steady_clock::now();
        while (true) {
            uint8_t irq = 0;
            st25r_read_reg(0x1A, irq);
            if (irq & mask) return irq;
            auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - start).count();
            if (elapsed >= timeout_ms) return 0;
            // No sleep — tight polling required for NFC timing
        }
    }
    bool st25r_init_nfca_reader()
    {
        mfc_direct_cmd(0xD6);              // ADJUST_REGULATORS
        delay_ms(5);
        st25r_write_reg(0x02, 0x80);  // OP_CONTROL: osc only
        delay_ms(10);
        { uint8_t dummy = 0; st25r_read_reg(0x1A, dummy); }

        st25r_write_reg(0x03, 0x08);  // MODE: ISO14443A initiator, OOK (tr_am=0)
        st25r_write_reg(0x04, 0x00);  // BIT_RATE: 106 kbps tx/rx
        st25r_write_reg(0x05, 0x00);  // ISO14443A: chip generates parity, CRC on
        st25r_write_reg(0x09, 0x03);  // STREAM_MODE cfg (ignored while MODE=ISO14443A)

        // Receiver front-end. Aligned with the ST25R3916 106 kbps reader
        // configuration that hardware-validated stacks use (RX full gain +
        // matching correlator), so weak card load-modulation is actually
        // demodulated. The previous RX_CONF3/4 gain-reduction values (0xD8/0x22)
        // and the missing correlator config could swallow the tag's answer,
        // which shows up as "no NT response" / nothing recovered.
        st25r_write_reg(0x0B, 0x08);  // RX_CONF1: 1st-stage zero 600 kHz
        st25r_write_reg(0x0C, 0x2D);  // RX_CONF2: AGC 3:1 + squelch after TX
        st25r_write_reg(0x0D, 0x00);  // RX_CONF3: HF op, full gain on AM/PM
        st25r_write_reg(0x0E, 0x00);  // RX_CONF4: no gain reduction
        write_spaceb(0x0C, 0x51);     // CORR_CONF1: corr_s0|s4|s6
        write_spaceb(0x0D, 0x00);     // CORR_CONF2: 424k mode off, sleep off

        // Antenna tuning + TX pulse shaping for 106 kbps Type A.
        st25r_write_reg(0x26, 0x82);  // ANT_TUNE_A
        st25r_write_reg(0x27, 0x82);  // ANT_TUNE_B
        write_spaceb(0x30, 0x40);     // OVERSHOOT_CONF1
        write_spaceb(0x31, 0x03);     // OVERSHOOT_CONF2
        write_spaceb(0x32, 0x40);     // UNDERSHOOT_CONF1
        write_spaceb(0x33, 0x03);     // UNDERSHOOT_CONF2

        mfc_direct_cmd(0xC8);              // NFC_INITIAL_FIELD_ON (RF collision avoidance)
        delay_ms(10);
        {
            uint8_t op = 0x80;
            st25r_read_reg(0x02, op);
            if (!st25r_write_reg(0x02, op | 0x48)) return false;  // tx_en|rx_en
        }
        delay_ms(5);
        { uint8_t dummy = 0; st25r_read_reg(0x1A, dummy); }
        return true;
    }

    bool st25r_set_aux_crc_mode(bool no_crc_rx)
    {
        uint8_t aux = 0;
        if (!st25r_read_reg(0x0A, aux)) return false;
        if (no_crc_rx) aux |= 0x80;
        else aux &= static_cast<uint8_t>(~0x80);
        return st25r_write_reg(0x0A, aux);
    }

    bool st25r_nfca_transceive(const uint8_t *tx,
                               uint8_t tx_len,
                               bool with_crc,
                               uint8_t *rx,
                               uint8_t &rx_len,
                               int timeout_ms,
                               uint8_t iso14443a_settings = 0x00,
                               bool no_crc_rx = false,
                               uint8_t last_bits = 0,
                               bool issue_stop = true)
    {
        auto &hexlog = NfcHexLog::get();
        if (!tx || tx_len == 0 || !rx || rx_len == 0) return false;
        hexlog.log_tx("NFC", tx, tx_len);
        if (!st25r_write_reg(0x05, iso14443a_settings)) return false;
        if (!st25r_set_aux_crc_mode(no_crc_rx)) return false;
        if (!st25r_config_nfca_rx_timers(timeout_ms)) return false;

        if (issue_stop) mfc_direct_cmd(0xC2);  // STOP
        mfc_direct_cmd(0xD5);  // RESET_RXGAIN
        mfc_direct_cmd(0xDB);  // CLEAR_FIFO
        if (!st25r_fifo_write(tx, tx_len)) return false;
        const uint16_t ntx_bytes = (last_bits == 0) ? tx_len : static_cast<uint16_t>(tx_len - 1);
        st25r_set_ntx(ntx_bytes, last_bits);
        st25r_clear_irq_regs();
        mfc_direct_cmd(with_crc ? 0xC4 : 0xC5);

        St25rIrqStatus first_irq;
        St25rIrqStatus last_irq;
        uint16_t fifo_cnt = 0;
        if (!st25r_wait_for_nfca_rx(first_irq, last_irq, timeout_ms)) {
            // Some frames can be fully received while RXE/RXS sampling is missed
            // by tight polling windows; do a short FIFO check before failing.
            if (!st25r_wait_fifo_after_missed_rxe(fifo_cnt)) return false;
        } else {
            if (!st25r_read_fifo_count(fifo_cnt)) return false;
        }
        if (fifo_cnt == 0) return false;
        const uint8_t to_read = std::min<uint16_t>(fifo_cnt, rx_len);
        if (!st25r_fifo_read(rx, to_read)) return false;
        if (fifo_cnt > to_read) {
            uint8_t sink[32] = {0};
            uint16_t rem = static_cast<uint16_t>(fifo_cnt - to_read);
            while (rem > 0) {
                const uint8_t n = static_cast<uint8_t>(std::min<uint16_t>(rem, sizeof(sink)));
                st25r_fifo_read(sink, n);
                rem = static_cast<uint16_t>(rem - n);
            }
        }
        rx_len = to_read;
        if (rx_len > 0) hexlog.log_rx("NFC", rx, rx_len);
        return true;
    }

    bool st25r_nfca_transmit_only(const uint8_t *tx,
                                  uint8_t tx_len,
                                  bool with_crc,
                                  uint8_t iso14443a_settings = 0x00,
                                  uint8_t last_bits = 0,
                                  int timeout_ms = 20)
    {
        if (!tx || tx_len == 0) return false;
        if (!st25r_write_reg(0x05, iso14443a_settings)) return false;
        if (!st25r_set_aux_crc_mode(false)) return false;

        mfc_direct_cmd(0xDB);  // CLEAR_FIFO
        if (!st25r_fifo_write(tx, tx_len)) return false;
        const uint16_t ntx_bytes = (last_bits == 0) ? tx_len : static_cast<uint16_t>(tx_len - 1);
        st25r_set_ntx(ntx_bytes, last_bits);
        { uint8_t dummy = 0; st25r_read_reg(0x1A, dummy); }
        mfc_direct_cmd(with_crc ? 0xC4 : 0xC5);

        const uint8_t irq = st25r_wait_irq(0x08 | 0x04, timeout_ms);
        return (irq & 0x08) != 0;
    }

    bool st25r_nfca_select_uid_current_field(std::vector<uint8_t> &uid, uint8_t &sak)
    {
        uid.clear();
        sak = 0;

        // WUPA short frame (retry once — some cards need extra RF stabilization time)
        mfc_direct_cmd(0xDB);
        mfc_direct_cmd(0xC7);
        uint8_t irq = st25r_wait_irq(0x10 | 0x04, 25);
        if (!(irq & 0x10)) {
            mfc_direct_cmd(0xDB);
            mfc_direct_cmd(0xC7);
            irq = st25r_wait_irq(0x10 | 0x04, 40);
        }
        if (!(irq & 0x10)) return false;
        uint8_t atqa_len = 0;
        uint8_t atqa[8] = {0};
        if (!st25r_read_reg(0x1E, atqa_len) || atqa_len < 2) return false;
        const uint8_t atqa_read = std::min<uint8_t>(atqa_len, sizeof(atqa));
        if (!st25r_fifo_read(atqa, atqa_read)) return false;
        if (atqa_len > atqa_read) {
            uint8_t sink[8] = {0};
            uint8_t rem = static_cast<uint8_t>(atqa_len - atqa_read);
            while (rem > 0) {
                const uint8_t n = std::min<uint8_t>(rem, sizeof(sink));
                st25r_fifo_read(sink, n);
                rem = static_cast<uint8_t>(rem - n);
            }
        }
        { uint8_t dummy = 0; st25r_read_reg(0x1A, dummy); }

        // CL1 anticollision
        const uint8_t anticol1[2] = {0x93, 0x20};
        uint8_t cl1_len = 8;
        uint8_t cl1[8] = {0};
        if (!st25r_nfca_transceive(anticol1, 2, false, cl1, cl1_len, 50, 0x01, false, 0)) return false;
        if (cl1_len < 5) return false;

        const uint8_t sel1[9] = {
            0x93, 0x70, cl1[0], cl1[1], cl1[2], cl1[3], cl1[4], 0x00, 0x00
        };
        const uint16_t sel1_c = crc_a(sel1, 7);
        uint8_t sel1_raw[9] = {
            sel1[0], sel1[1], sel1[2], sel1[3], sel1[4], sel1[5], sel1[6],
            static_cast<uint8_t>(sel1_c & 0xFF),
            static_cast<uint8_t>((sel1_c >> 8) & 0xFF)
        };
        uint8_t sak_len = 4;
        uint8_t sak_buf[4] = {0};
        if (!st25r_nfca_transceive(sel1_raw, sizeof(sel1_raw), false, sak_buf, sak_len, 50, 0x00, false, 0)) return false;
        if (sak_len < 1) return false;
        sak = sak_buf[0];

        // GroveNFC behavior: CT(0x88) means cascade UID.
        // Some readers/cards may not present SAK cascade bit reliably in this step.
        const bool cascade = (cl1[0] == 0x88);
        if (!cascade) {
            uid.assign(cl1, cl1 + 4);
            return true;
        }

        const uint8_t anticol2[2] = {0x95, 0x20};
        uint8_t cl2_len = 8;
        uint8_t cl2[8] = {0};
        if (!st25r_nfca_transceive(anticol2, 2, false, cl2, cl2_len, 50, 0x01, false, 0)) return false;
        if (cl2_len < 5) return false;

        const uint8_t sel2[9] = {
            0x95, 0x70, cl2[0], cl2[1], cl2[2], cl2[3], cl2[4], 0x00, 0x00
        };
        const uint16_t sel2_c = crc_a(sel2, 7);
        uint8_t sel2_raw[9] = {
            sel2[0], sel2[1], sel2[2], sel2[3], sel2[4], sel2[5], sel2[6],
            static_cast<uint8_t>(sel2_c & 0xFF),
            static_cast<uint8_t>((sel2_c >> 8) & 0xFF)
        };
        sak_len = 4;
        std::memset(sak_buf, 0, sizeof(sak_buf));
        if (!st25r_nfca_transceive(sel2_raw, sizeof(sel2_raw), false, sak_buf, sak_len, 50, 0x00, false, 0)) return false;
        if (sak_len < 1) return false;
        sak = sak_buf[0];

        uid = {cl1[1], cl1[2], cl1[3], cl2[0], cl2[1], cl2[2], cl2[3]};
        return true;
    }

    bool st25r_nfca_reselect_current_field(std::vector<uint8_t> &uid,
                                           uint8_t &sak,
                                           bool send_halt_pre_step = false)
    {
        if (send_halt_pre_step) {
            const uint8_t halt_no_crc[2] = {0x50, 0x00};
            (void)st25r_nfca_transmit_only(halt_no_crc, 2, false, 0x00, 0, 25);
            delay_ms(5);
        }
        return st25r_nfca_select_uid_current_field(uid, sak);
    }

    bool st25r_nfca_select_uid(std::vector<uint8_t> &uid,
                               uint8_t &sak,
                               bool send_halt_pre_step = false)
    {
        if (!st25r_init_nfca_reader()) return false;
        return st25r_nfca_reselect_current_field(uid, sak, send_halt_pre_step);
    }

    bool st25r_mfc_send_encrypted(Crypto1Local &crypto, const uint8_t *tx, uint8_t tx_len)
    {
        if (!tx || tx_len == 0 || tx_len > 32) return false;

        uint8_t plain[34] = {0};
        std::memcpy(plain, tx, tx_len);
        const uint16_t crc = crc_a(tx, tx_len);
        plain[tx_len] = static_cast<uint8_t>(crc & 0xFF);
        plain[tx_len + 1] = static_cast<uint8_t>((crc >> 8) & 0xFF);

        const uint8_t tx_with_crc = static_cast<uint8_t>(tx_len + 2);
        uint8_t enc[34] = {0};
        const uint32_t parity = crypto.encrypt_stream(enc, plain, tx_with_crc);

        const uint16_t total_bits = static_cast<uint16_t>(9U * tx_with_crc);
        const uint8_t stream_len = static_cast<uint8_t>((total_bits + 7U) >> 3);
        uint8_t bitstream[40] = {0};
        append_parity(bitstream, sizeof(bitstream), enc, tx_with_crc, parity);

        if (!st25r_write_reg(0x05, 0xC0)) return false;  // no_tx_par | no_rx_par (MFC encrypted parity framing)

        mfc_direct_cmd(0xDB);
        if (!st25r_fifo_write(bitstream, stream_len)) return false;
        st25r_set_ntx(static_cast<uint16_t>(total_bits >> 3), static_cast<uint8_t>(total_bits & 0x07));
        st25r_clear_irq_regs();
        mfc_direct_cmd(0xC5);  // TRANSMIT_WITHOUT_CRC
        return true;
    }

    bool st25r_mfc_transceive_encrypted(Crypto1Local &crypto,
                                        uint8_t *rx,
                                        uint8_t &rx_len,
                                        const uint8_t *tx,
                                        uint8_t tx_len,
                                        int timeout_ms,
                                        bool include_crc,
                                        bool decrypt)
    {
        if (!rx || rx_len == 0 || !tx || tx_len == 0) return false;

        if (!st25r_set_aux_crc_mode(include_crc)) return false;
        if (!st25r_mfc_send_encrypted(crypto, tx, tx_len)) return false;

        const uint8_t expect_plain = static_cast<uint8_t>(rx_len + (include_crc ? 2 : 0));
        const uint16_t expect_bits = static_cast<uint16_t>(expect_plain * 9U);
        const uint8_t expect_encoded = static_cast<uint8_t>((expect_bits + 7U) >> 3);

        uint8_t encoded[48] = {0};
        St25rIrqStatus first_irq;
        St25rIrqStatus last_irq;
        uint16_t fifo_cnt = 0;
        if (!st25r_wait_for_nfca_rx(first_irq, last_irq, timeout_ms)) {
            if (!st25r_wait_fifo_after_missed_rxe(fifo_cnt)) return false;
        } else {
            if (!st25r_read_fifo_count(fifo_cnt)) return false;
        }
        if (fifo_cnt < expect_encoded) return false;
        if (!st25r_fifo_read(encoded, expect_encoded)) return false;
        if (fifo_cnt > expect_encoded) {
            uint8_t sink[32] = {0};
            uint16_t rem = static_cast<uint16_t>(fifo_cnt - expect_encoded);
            while (rem > 0) {
                const uint8_t n = static_cast<uint8_t>(std::min<uint16_t>(rem, sizeof(sink)));
                st25r_fifo_read(sink, n);
                rem = static_cast<uint16_t>(rem - n);
            }
        }

        uint8_t rbuf[34] = {0};
        uint8_t rpar[34] = {0};
        uint16_t decoded_len = 0;
        if (!decode_st25r3916_parity_frame(encoded, expect_bits, rbuf, rpar, sizeof(rbuf), decoded_len) ||
            decoded_len != expect_plain) {
            return false;
        }

        if (decrypt) {
            if (expect_plain == 1) {
                const uint8_t ret = static_cast<uint8_t>(rbuf[0] & 0x0F);
                uint8_t res = 0;
                res |= static_cast<uint8_t>(crypto.step_with(0) ^ ((ret >> 0) & 1U)) << 0;
                res |= static_cast<uint8_t>(crypto.step_with(0) ^ ((ret >> 1) & 1U)) << 1;
                res |= static_cast<uint8_t>(crypto.step_with(0) ^ ((ret >> 2) & 1U)) << 2;
                res |= static_cast<uint8_t>(crypto.step_with(0) ^ ((ret >> 3) & 1U)) << 3;
                if (res != 0x0A) return false;
                rx[0] = res;
                rx_len = 1;
                return true;
            }

            for (uint8_t i = 0; i < expect_plain; ++i) {
                rbuf[i] ^= crypto.step8(0, false);
                const uint8_t plain_parity = static_cast<uint8_t>(crypto.parity_keystream_bit() ^ rpar[i]);
                if (Crypto1Local::oddparity8(rbuf[i]) != plain_parity) return false;
            }
        }

        if (include_crc) {
            if (expect_plain < 3) return false;
            const uint16_t crc_calc = crc_a(rbuf, rx_len);
            const uint16_t crc_rx = static_cast<uint16_t>(rbuf[expect_plain - 2]) |
                                    (static_cast<uint16_t>(rbuf[expect_plain - 1]) << 8);
            if (crc_calc != crc_rx) return false;
        }

        std::memcpy(rx, rbuf, rx_len);
        return true;
    }

    bool st25r_mfc_authenticate(uint8_t auth_cmd,
                                uint8_t block,
                                const std::array<uint8_t, 6> &key,
                                const std::vector<uint8_t> &uid,
                                Crypto1Local &crypto,
                                uint32_t *nt0_out = nullptr)
    {
        auto &hexlog = NfcHexLog::get();
        char auth_label[32];
        std::snprintf(auth_label, sizeof(auth_label), "MFC-AUTH blk%02X cmd%02X", block, auth_cmd);

        uint8_t rb_len = 8;
        uint8_t rb[8] = {0};
        const uint8_t auth_frame[2] = {auth_cmd, block};
        hexlog.log_tx(auth_label, auth_frame, 2);
        if (!st25r_nfca_transceive(auth_frame, 2, true, rb, rb_len, 40, 0x00, false, 0) || rb_len < 4) {
            hexlog.log_event(auth_label, "FAIL: no NT response");
            return false;
        }
        hexlog.log_rx(auth_label, rb, rb_len);  // NT

        if (uid.size() < 4) return false;
        std::this_thread::sleep_for(std::chrono::microseconds(90));

        uint8_t tail4[4] = {uid[uid.size() - 4], uid[uid.size() - 3], uid[uid.size() - 2], uid[uid.size() - 1]};
        const uint32_t u32 = array_to32(tail4);
        const uint32_t nt = array_to32(rb);
        if (nt0_out) *nt0_out = nt;  // plaintext first-auth nonce (nested-attack PRNG anchor)

        static thread_local std::mt19937 rng(static_cast<uint32_t>(
            std::chrono::steady_clock::now().time_since_epoch().count()));
        const uint32_t nr_seed = rng();
        uint8_t nr_bytes[4] = {
            static_cast<uint8_t>((nr_seed >> 24) & 0xFFU),
            static_cast<uint8_t>((nr_seed >> 16) & 0xFFU),
            static_cast<uint8_t>((nr_seed >> 8) & 0xFFU),
            static_cast<uint8_t>(nr_seed & 0xFFU)
        };

        uint8_t ab[8] = {0};
        uint8_t parity = 0;

        crypto.init(key_to64(key));
        (void)crypto.inject(u32, nt, false);

        uint32_t reader_prng = prng_successor_local(nt, 32U);
        for (uint8_t i = 0; i < 4; ++i) {
            const uint8_t v = nr_bytes[i];
            ab[i] = static_cast<uint8_t>(crypto.step8(v, false) ^ v);
            parity |= static_cast<uint8_t>((crypto.parity_keystream_bit() ^ Crypto1Local::oddparity8(v)) & 0x01U) << i;
        }
        for (uint8_t i = 0; i < 4; ++i) {
            reader_prng = prng_successor_local(reader_prng, 8U);
            const uint8_t plain_byte = static_cast<uint8_t>(reader_prng & 0xFFU);
            // AR bytes use keystream generated with zero input, then XOR plain successor byte.
            ab[4U + i] = static_cast<uint8_t>(crypto.step8(0x00, false) ^ plain_byte);
            parity |= static_cast<uint8_t>((crypto.parity_keystream_bit() ^ Crypto1Local::oddparity8(plain_byte)) & 0x01U) << (4U + i);
        }
        const uint32_t expected_at = prng_successor_local(reader_prng, 32U);
        const uint8_t expected_at_bytes[4] = {
            static_cast<uint8_t>((expected_at >> 24) & 0xFFU),
            static_cast<uint8_t>((expected_at >> 16) & 0xFFU),
            static_cast<uint8_t>((expected_at >> 8) & 0xFFU),
            static_cast<uint8_t>(expected_at & 0xFFU)
        };

        uint8_t bitstream[9] = {0};
        append_parity(bitstream, sizeof(bitstream), ab, sizeof(ab), parity);

        mfc_direct_cmd(0xD5);  // RESET_RX_GAIN
        if (!st25r_write_reg(0x05, 0xC0)) return false;  // no_tx_par | no_rx_par
        if (!st25r_set_aux_crc_mode(true)) return false; // no_crc_rx

        mfc_direct_cmd(0xDB);
        hexlog.log_tx(auth_label, bitstream, sizeof(bitstream));  // {NR,AR} encrypted
        if (!st25r_fifo_write(bitstream, sizeof(bitstream))) {
            hexlog.log_event(auth_label, "FAIL: FIFO write NR/AR");
            return false;
        }
        st25r_set_ntx(sizeof(bitstream), 0);
        st25r_clear_irq_regs();
        mfc_direct_cmd(0xC5);  // TRANSMIT_WITHOUT_CRC

        constexpr uint16_t at_bits = 4U * 9U;
        constexpr uint8_t at_encoded_len = static_cast<uint8_t>((at_bits + 7U) >> 3);
        St25rIrqStatus first_irq;
        St25rIrqStatus last_irq;
        uint16_t fifo_cnt = 0;
        if (!st25r_wait_for_nfca_rx(first_irq, last_irq, 50)) {
            if (!st25r_wait_fifo_after_missed_rxe(fifo_cnt)) {
                hexlog.log_event(auth_label, "FAIL: timeout waiting AT");
                return false;
            }
        } else {
            if (!st25r_read_fifo_count(fifo_cnt)) {
                hexlog.log_event(auth_label, "FAIL: timeout waiting AT");
                return false;
            }
        }
        if (fifo_cnt < at_encoded_len) {
            hexlog.log_event(auth_label, "FAIL: timeout waiting AT");
            return false;
        }

        uint8_t ba_encoded[at_encoded_len] = {0};
        if (!st25r_fifo_read(ba_encoded, sizeof(ba_encoded))) {
            hexlog.log_event(auth_label, "FAIL: FIFO read AT");
            return false;
        }
        if (fifo_cnt > at_encoded_len) {
            uint8_t sink[16] = {0};
            uint16_t rem = static_cast<uint16_t>(fifo_cnt - at_encoded_len);
            while (rem > 0) {
                const uint8_t n = static_cast<uint8_t>(std::min<uint16_t>(rem, sizeof(sink)));
                st25r_fifo_read(sink, n);
                rem = static_cast<uint16_t>(rem - n);
            }
        }
        hexlog.log_rx(auth_label, ba_encoded, sizeof(ba_encoded));  // AT encoded

        uint8_t ba[4] = {0};
        uint8_t ba_parity[4] = {0};
        uint16_t ba_len = 0;
        if (!decode_st25r3916_parity_frame(ba_encoded, at_bits, ba, ba_parity, sizeof(ba), ba_len) || ba_len != 4) {
            hexlog.log_event(auth_label, "FAIL: decode AT frame");
            return false;
        }

        uint8_t at2[4] = {0};
        for (int i = 0; i < 4; ++i) {
            at2[i] = static_cast<uint8_t>(ba[i] ^ crypto.step8(0, false));
            const uint8_t plain_parity = static_cast<uint8_t>(crypto.parity_keystream_bit() ^ ba_parity[i]);
            if (Crypto1Local::oddparity8(at2[i]) != plain_parity) {
                char pmsg[48];
                std::snprintf(pmsg, sizeof(pmsg), "FAIL: parity mismatch byte %d", i);
                hexlog.log_event(auth_label, pmsg);
                hexlog.log_rx(auth_label, at2, 4);  // partial AT decrypt for inspection
                return false;
            }
        }

        if (std::memcmp(at2, expected_at_bytes, sizeof(at2)) != 0) {
            hexlog.log_rx(auth_label, at2, 4);
            hexlog.log_event(auth_label, "FAIL: AT mismatch suc3");
            return false;
        }

        hexlog.log_event(auth_label, "OK");
        return true;
    }

    bool st25r_mfc_read_block(Crypto1Local &crypto, uint8_t block, std::array<uint8_t, 16> &out)
    {
        auto &hexlog = NfcHexLog::get();
        char lbl[24];
        std::snprintf(lbl, sizeof(lbl), "MFC-READ blk%02X", block);
        const uint8_t cmd_plain[2] = {0x30, block};
        hexlog.log_tx(lbl, cmd_plain, 2);  // plaintext read cmd (goes out encrypted)
        uint8_t rx_len = 16;
        uint8_t rx[16] = {0};
        const uint8_t cmd[2] = {0x30, block};
        if (!st25r_mfc_transceive_encrypted(crypto, rx, rx_len, cmd, sizeof(cmd), 40, true, true) || rx_len != 16) {
            hexlog.log_event(lbl, "FAIL");
            return false;
        }
        hexlog.log_rx(lbl, rx, 16);
        std::copy(rx, rx + 16, out.begin());
        return true;
    }

    // Read an encrypted 4-bit ACK nibble that follows a crypto1 write frame.
    // The MIFARE ACK is a bare 4-bit frame (no parity, no CRC), so it must be
    // read straight from the FIFO rather than through the 9-bit parity decoder
    // used for byte responses. Advances the cipher by exactly 4 keystream bits
    // (matching the 4-bit response) so the next frame stays in sync.
    bool st25r_mfc_read_enc_ack(Crypto1Local &crypto, int timeout_ms)
    {
        St25rIrqStatus first_irq, last_irq;
        uint16_t fifo_cnt = 0;
        if (!st25r_wait_for_nfca_rx(first_irq, last_irq, timeout_ms)) {
            if (!st25r_wait_fifo_after_missed_rxe(fifo_cnt)) return false;
        } else {
            if (!st25r_read_fifo_count(fifo_cnt)) return false;
        }
        if (fifo_cnt < 1) return false;
        uint8_t raw[8] = {0};
        const uint8_t n = static_cast<uint8_t>(std::min<uint16_t>(fifo_cnt, sizeof(raw)));
        if (!st25r_fifo_read(raw, n)) return false;
        // 4 ACK bits are LSB-first in the low nibble of the first FIFO byte.
        const uint8_t enc = static_cast<uint8_t>(raw[0] & 0x0F);
        uint8_t res = 0;
        for (int b = 0; b < 4; ++b)
            res |= static_cast<uint8_t>(crypto.step_with(0) ^ ((enc >> b) & 1U)) << b;
        return res == 0x0A;
    }

    // Authenticated crypto1 WRITE of one 16-byte block (MIFARE write cmd 0xA0).
    // Requires an active authenticated session (crypto) on this block's sector.
    // Two frames, each answered by an encrypted 4-bit ACK nibble (0x0A):
    //   1) 0xA0 + block   2) 16 data bytes.  Used for Gen2/CUID magic clones
    //   (block 0 is writable on those cards).
    bool st25r_mfc_write_block(Crypto1Local &crypto, uint8_t block, const uint8_t data[16])
    {
        auto &hexlog = NfcHexLog::get();
        char lbl[24];
        std::snprintf(lbl, sizeof(lbl), "MFC-WRITE blk%02X", block);

        // Phase 1: WRITE command 0xA0 + block (+CRC), expect 4-bit ACK.
        const uint8_t cmd[2] = {0xA0, block};
        if (!st25r_set_aux_crc_mode(true)) return false;
        if (!st25r_mfc_send_encrypted(crypto, cmd, sizeof(cmd))) {
            hexlog.log_event(lbl, "FAIL: cmd tx");
            return false;
        }
        if (!st25r_mfc_read_enc_ack(crypto, 60)) {
            hexlog.log_event(lbl, "FAIL: no cmd ACK");
            return false;
        }
        // Phase 2: 16 data bytes (+CRC), expect 4-bit ACK.
        if (!st25r_set_aux_crc_mode(true)) return false;
        if (!st25r_mfc_send_encrypted(crypto, data, 16)) {
            hexlog.log_event(lbl, "FAIL: data tx");
            return false;
        }
        if (!st25r_mfc_read_enc_ack(crypto, 60)) {
            hexlog.log_event(lbl, "FAIL: no data ACK");
            return false;
        }
        return true;
    }

    // ───────────────────────────────────────────────────────────────────────
    //  Nested crypto1 nonce collection (M5 NFC CAP acting as a reader).
    //
    //  The realistic single-device equivalent of MFKey64: given one key the
    //  card already accepts (e.g. a factory key on sector 0), recover the keys
    //  of other sectors without a PN532Killer and without sniffing a genuine
    //  reader. After authenticating to the known sector, the reader issues a
    //  *nested* AUTH to the target sector; the card answers with its nonce
    //  ENCRYPTED under the target-sector cipher (nt_enc = nt ^ ks(uid^nt)) plus
    //  the per-byte parity bits. Those feed the `nested` solver, which — knowing
    //  the plaintext nonce is prng_successor(anchor, d) for d near a calibrated
    //  hint — recovers the target key.
    //
    //  Hardware/timing caveat (same class of caveat as the crypto1 dump and the
    //  MFKey32v2 sniffer): the PRNG advance anchor→target is calibrated against
    //  the known sector and absorbed by a search window, but real host-timing
    //  jitter on the CAP has not been measured on-device here.
    // ───────────────────────────────────────────────────────────────────────

    // One captured nested authentication.
    struct NestedNonce {
        uint32_t anchor = 0;  // plaintext nonce of the known-key auth that set the PRNG timeline
        uint32_t nt_enc = 0;  // encrypted target-sector nonce, big-endian word, as received
        uint8_t  parity = 0;  // 4 wire parity bits, bit i = nonce byte i (byte 0 = MSB)
        bool     valid  = false;
    };

    struct NestedCollection {
        uint32_t uid = 0;       // 4-byte UID word used in authentication
        NestedNonce a;          // first nonce (anchor A)
        NestedNonce b;          // second nonce (distinct anchor B)
        int d_hint = 0;         // calibrated PRNG distance anchor→target
        int window = 12;        // ± search window around d_hint
        bool static_nonce = false;  // card with a fixed (non-PRNG) nonce
        bool valid = false;
    };

    // PRNG distance a→b: smallest d with prng_successor_local(a,d)==b over one
    // LFSR period, or -1 if unrelated (static-nonce / non-weak card).
    static int nonce_distance_local(uint32_t a, uint32_t b)
    {
        uint32_t x = a;
        for (int d = 0; d < 0xFFFF; ++d) {
            if (x == b) return d;
            x = prng_successor_local(x, 1U);
        }
        return -1;
    }

    // Stream-decrypt a nested nonce captured from a sector whose key we KNOW:
    // recover nt from nt_enc = nt ^ ks(known_key, uid^nt). Keystream bit i
    // depends only on uid^nt bits already decrypted, so we decrypt bit by bit.
    static uint32_t decrypt_nested_nonce(uint64_t known_key, uint32_t uid, uint32_t nt_enc)
    {
        Crypto1Local c;
        c.init(known_key);
        uint32_t nt = 0;
        for (int i = 0; i < 32; ++i) {
            const int wb = i ^ 24;  // big-endian bit position within the word
            const uint8_t ks = c.parity_keystream_bit();              // filter() before stepping
            const uint8_t ct = static_cast<uint8_t>((nt_enc >> wb) & 1U);
            const uint8_t pt = static_cast<uint8_t>(ks ^ ct);         // decrypted nonce bit
            nt |= static_cast<uint32_t>(pt) << wb;
            const uint8_t uid_bit = static_cast<uint8_t>((uid >> wb) & 1U);
            c.step_with((uid_bit ^ pt) != 0, false);                  // feed uid^nt (plaintext fb)
        }
        return nt;
    }

#if defined(__linux__)
    // Issue an encrypted nested AUTH(auth_cmd, block) over the current
    // (already-authenticated) session cipher and capture the tag's 4-byte nonce
    // response exactly as transmitted (encrypted) plus its 4 parity bits.
    bool st25r_mfc_nested_nonce(Crypto1Local &session, uint8_t auth_cmd, uint8_t block,
                                uint32_t &nt_enc_out, uint8_t &par_out)
    {
        const uint8_t cmd[2] = {auth_cmd, block};
        // Nested AUTH command is sent encrypted WITH CRC-A (send_encrypted appends
        // it); the card answers with a 4-byte nonce, no CRC.
        if (!st25r_set_aux_crc_mode(true)) return false;
        if (!st25r_mfc_send_encrypted(session, cmd, sizeof(cmd))) return false;

        constexpr uint16_t nonce_bits = 4U * 9U;                      // 4 bytes, byte+parity each
        constexpr uint8_t  nonce_enc_len = static_cast<uint8_t>((nonce_bits + 7U) >> 3);  // 5

        uint8_t encoded[8] = {0};
        St25rIrqStatus first_irq;
        St25rIrqStatus last_irq;
        uint16_t fifo_cnt = 0;
        if (!st25r_wait_for_nfca_rx(first_irq, last_irq, 50)) {
            if (!st25r_wait_fifo_after_missed_rxe(fifo_cnt)) return false;
        } else {
            if (!st25r_read_fifo_count(fifo_cnt)) return false;
        }
        if (fifo_cnt < nonce_enc_len) return false;
        if (!st25r_fifo_read(encoded, nonce_enc_len)) return false;
        if (fifo_cnt > nonce_enc_len) {
            uint8_t sink[16] = {0};
            uint16_t rem = static_cast<uint16_t>(fifo_cnt - nonce_enc_len);
            while (rem > 0) {
                const uint8_t n = static_cast<uint8_t>(std::min<uint16_t>(rem, sizeof(sink)));
                st25r_fifo_read(sink, n);
                rem = static_cast<uint16_t>(rem - n);
            }
        }

        uint8_t nbytes[4] = {0};
        uint8_t npar[4] = {0};
        uint16_t nlen = 0;
        if (!decode_st25r3916_parity_frame(encoded, nonce_bits, nbytes, npar, sizeof(nbytes), nlen) ||
            nlen != 4) {
            return false;
        }

        nt_enc_out = array_to32(nbytes);
        uint8_t p = 0;
        for (int i = 0; i < 4; ++i) p |= static_cast<uint8_t>((npar[i] & 1U) << i);
        par_out = p;
        return true;
    }

    // Collect two nested nonces for cracking `target_block`'s key, using
    // `known_block` + `known_key` (known_cmd = 0x60/0x61) as the anchor sector.
    // target_cmd selects key A (0x60) or key B (0x61) of the target sector.
    bool nested_collect(uint8_t known_block, const std::array<uint8_t, 6> &known_key, uint8_t known_cmd,
                        uint8_t target_block, uint8_t target_cmd,
                        NestedCollection &out, std::string *error)
    {
        if (fd_ < 0) { if (error) *error = "SPI device not open"; return false; }
        QuietLog quiet(*this);  // suppress per-SPI-frame spam; keep nested/MFC-AUTH events

        std::vector<uint8_t> uid0;
        uint8_t sak0 = 0;
        if (!st25r_nfca_select_uid(uid0, sak0) || uid0.size() < 4) {
            if (error) *error = "nested: card select failed";
            set_rf_field(false);
            return false;
        }
        const std::string selected_uid = hex_compact(uid0.data(), uid0.size());
        const uint8_t tail4[4] = {uid0[uid0.size() - 4], uid0[uid0.size() - 3],
                                  uid0[uid0.size() - 2], uid0[uid0.size() - 1]};
        out.uid = array_to32(tail4);
        const uint64_t kknown = key_to64(known_key);

        auto reselect_auth = [&](Crypto1Local &crypto, uint32_t *nt0) -> bool {
            std::vector<uint8_t> su;
            uint8_t ss = 0;
            if (!st25r_nfca_select_uid(su, ss)) return false;
            if (hex_compact(su.data(), su.size()) != selected_uid) return false;
            return st25r_mfc_authenticate(known_cmd, known_block, known_key, su, crypto, nt0);
        };

        // Calibration: repeat auth(known) → nested-auth(known, decryptable),
        // which has the SAME frame lengths as a target round, and measure the
        // PRNG advance each time. The field free-runs the tag PRNG, so host
        // scheduling makes this distance jitter; take several samples and use
        // the median as the hint with the observed spread sizing the window.
        constexpr int kCalibSamples = 7;
        int dsamp[kCalibSamples];
        int ngot = 0;              // samples with a valid PRNG distance
        int static_count = 0;      // captures whose nonce was NOT PRNG-linked
        int cap_count = 0;         // nested-nonce captures that succeeded
        uint32_t nt_cal_last = 0;
        bool any_cal_auth = false;
        for (int i = 0; i < kCalibSamples; ++i) {
            Crypto1Local cal;
            uint32_t nt0_cal = 0;
            if (!reselect_auth(cal, &nt0_cal)) continue;
            any_cal_auth = true;
            uint32_t enc_cal = 0;
            uint8_t par_cal = 0;
            if (!st25r_mfc_nested_nonce(cal, known_cmd, known_block, enc_cal, par_cal)) continue;
            ++cap_count;
            nt_cal_last = decrypt_nested_nonce(kknown, out.uid, enc_cal);
            const int d_cal = nonce_distance_local(nt0_cal, nt_cal_last);
            {
                char dm[88];
                std::snprintf(dm, sizeof(dm), "cal sample %d: nt0=%08x ntn=%08x d=%d",
                              i, nt0_cal, nt_cal_last, d_cal);
                NfcHexLog::get().log_event("nested", dm);
            }
            // A single glitched capture can look non-PRNG; don't abort on the
            // first -1. Keep every valid distance and only conclude "static"
            // when NO sample was PRNG-linked.
            if (d_cal < 0) { ++static_count; continue; }
            dsamp[ngot++] = d_cal;
        }

        if (ngot > 0) {
            // At least one PRNG-linked sample → weak-nonce card. Use the valid
            // samples; glitched (-1) captures are ignored.
            std::sort(dsamp, dsamp + ngot);
            const int median = dsamp[ngot / 2];
            const int lo = dsamp[0];
            const int hi = dsamp[ngot - 1];
            const int spread = std::max(median - lo, hi - median);
            // Window covers the observed jitter plus margin, floored so a single
            // unlucky calibration still leaves room, capped at the solver limit.
            constexpr int kMargin = 6, kFloor = 8, kCeil = 24;
            out.static_nonce = false;
            out.d_hint = median;
            out.window = std::min(kCeil, std::max(kFloor, spread + kMargin));
            char sm[72];
            std::snprintf(sm, sizeof(sm), "cal: weak PRNG, %d/%d valid, d_hint=%d W=%d",
                          ngot, cap_count, out.d_hint, out.window);
            NfcHexLog::get().log_event("nested", sm);
        } else if (cap_count > 0 && static_count == cap_count) {
            // Every successful capture was non-PRNG → genuine static/hardened nonce.
            out.static_nonce = true;
            out.d_hint = 0;
            out.window = 0;
            NfcHexLog::get().log_event("nested",
                "cal: static/hardened nonce (no PRNG distance in any sample)");
        } else {
            if (error) *error = any_cal_auth ? "nested: calibration nonce capture failed"
                                             : "nested: known-key auth failed (calibration)";
            set_rf_field(false);
            return false;
        }
        const uint32_t nt_cal = nt_cal_last;

        // Two target rounds with distinct anchors (first-auth plaintext nonces).
        auto one_round = [&](NestedNonce &slot) -> bool {
            Crypto1Local crypto;
            uint32_t anchor = 0;
            if (!reselect_auth(crypto, &anchor)) return false;
            uint32_t enc = 0;
            uint8_t par = 0;
            if (!st25r_mfc_nested_nonce(crypto, target_cmd, target_block, enc, par)) return false;
            slot.anchor = anchor;
            slot.nt_enc = enc;
            slot.parity = par;
            slot.valid = true;
            return true;
        };

        if (!one_round(out.a)) {
            if (error) *error = "nested: target nonce A capture failed";
            set_rf_field(false);
            return false;
        }
        if (!one_round(out.b)) {
            if (error) *error = "nested: target nonce B capture failed";
            set_rf_field(false);
            return false;
        }

        set_rf_field(false);

        // For a static-nonce card every nonce is the same constant (nt_cal, the
        // decrypted known-sector nonce), so both anchors are that plaintext and
        // the solver runs at d=0 (nt = prng_successor(anchor, 0) = anchor).
        if (out.static_nonce) {
            out.a.anchor = nt_cal;
            out.b.anchor = nt_cal;
        }
        out.valid = out.a.valid && out.b.valid;
        return out.valid;
    }

    // ---- Hardnested (hardened-card) nonce collection -----------------------
    // A hardened MIFARE Classic (EV1 / many clones) does NOT draw its nonces
    // from the weak 16-bit LFSR, so the classic nested distance attack is
    // impossible (calibration above reports static/hardened). The hardnested
    // attack instead exploits the *parity* leak: for each nested auth the tag
    // leaks ~1 bit about the keystream via the transmitted parity bits. With a
    // few thousand (encrypted-nonce, parity) samples a state-table solver
    // recovers the key. This method is Stage 1: it only COLLECTS the samples on
    // the CAP; the heavy solve runs from the bundled `hardnested` binary (or on
    // a PC) over the saved nonce file.
    struct HardnestedData {
        uint32_t uid = 0;       // last 4 bytes of UID (big-endian)
        uint8_t  target_block = 0;
        uint8_t  target_cmd = 0x60;   // 0x60 key A / 0x61 key B of the target
        std::vector<uint32_t> nt_enc; // encrypted nonces (one per nested auth)
        std::vector<uint8_t>  par;     // 4 parity bits each (bit i = byte i)
    };

    // Collect `want` (encrypted-nonce, parity) samples for `target_block`'s key,
    // anchoring on the known sector `known_block`+`known_key` (known_cmd 60/61).
    // Logs a running count under the "nested" tag. Returns false only if the
    // card cannot be selected or not a single sample was captured.
    bool hardnested_collect(uint8_t known_block, const std::array<uint8_t, 6> &known_key,
                            uint8_t known_cmd, uint8_t target_block, uint8_t target_cmd,
                            int want, HardnestedData &out, std::string *error)
    {
        if (fd_ < 0) { if (error) *error = "SPI device not open"; return false; }
        if (want <= 0) want = 2048;
        QuietLog quiet(*this);  // suppress per-SPI-frame spam; keep event logs

        std::vector<uint8_t> uid0;
        uint8_t sak0 = 0;
        if (!st25r_nfca_select_uid(uid0, sak0) || uid0.size() < 4) {
            if (error) *error = "hardnested: card select failed";
            set_rf_field(false);
            return false;
        }
        const std::string selected_uid = hex_compact(uid0.data(), uid0.size());
        const uint8_t tail4[4] = {uid0[uid0.size() - 4], uid0[uid0.size() - 3],
                                  uid0[uid0.size() - 2], uid0[uid0.size() - 1]};
        out.uid = array_to32(tail4);
        out.target_block = target_block;
        out.target_cmd = target_cmd;
        out.nt_enc.clear();
        out.par.clear();
        out.nt_enc.reserve(static_cast<size_t>(want));
        out.par.reserve(static_cast<size_t>(want));

        int fail_streak = 0;
        for (int i = 0; i < want; ++i) {
            std::vector<uint8_t> su;
            uint8_t ss = 0;
            Crypto1Local crypto;
            if (!st25r_nfca_select_uid(su, ss) ||
                hex_compact(su.data(), su.size()) != selected_uid ||
                !st25r_mfc_authenticate(known_cmd, known_block, known_key, su, crypto)) {
                if (++fail_streak > 40) break;
                continue;
            }
            uint32_t enc = 0;
            uint8_t par = 0;
            if (!st25r_mfc_nested_nonce(crypto, target_cmd, target_block, enc, par)) {
                if (++fail_streak > 40) break;
                continue;
            }
            fail_streak = 0;
            out.nt_enc.push_back(enc);
            out.par.push_back(par);
            if ((out.nt_enc.size() & 0xFFU) == 0) {
                char pm[64];
                std::snprintf(pm, sizeof(pm), "hardnested: collected %u/%d nonces",
                              static_cast<unsigned>(out.nt_enc.size()), want);
                NfcHexLog::get().log_event("nested", pm);
            }
        }

        set_rf_field(false);
        if (out.nt_enc.empty()) {
            if (error) *error = "hardnested: no nonces captured";
            return false;
        }
        char dm[80];
        std::snprintf(dm, sizeof(dm), "hardnested: done, %u nonces (blk%02X cmd%02X)",
                      static_cast<unsigned>(out.nt_enc.size()), target_block, target_cmd);
        NfcHexLog::get().log_event("nested", dm);
        return true;
    }

    // Per-sector key knowledge for a nested attack plan.
    struct NestedTargetSector {
        int sector = 0;
        int trailer_block = 0;
        bool key_a_known = false;
        bool key_b_known = false;
        std::array<uint8_t, 6> key_a{};
        std::array<uint8_t, 6> key_b{};
    };

    struct NestedPlan {
        bool valid = false;
        uint32_t uid = 0;
        uint8_t sak = 0;
        int sector_count = 0;
        int known_block = 0;                 // trailer block of an authenticable sector
        std::array<uint8_t, 6> known_key{};  // a key the card already accepts
        uint8_t known_cmd = 0x60;            // 0x60 key A / 0x61 key B for known_block
        std::vector<NestedTargetSector> sectors;
    };

    // Probe the dictionary across every sector to build a nested-attack plan:
    // which sectors' keys are already known (the anchor candidates) and which
    // remain to be recovered. Needs at least one known key to anchor from.
    bool nested_prepare(const std::vector<std::string> *key_hex_list,
                        const std::string &tag_hint,
                        NestedPlan &plan,
                        std::string *error)
    {
        if (fd_ < 0) { if (error) *error = "SPI device not open"; return false; }
        QuietLog quiet(*this);  // suppress per-SPI-frame spam; keep nested/MFC-AUTH events

        std::vector<uint8_t> uid;
        uint8_t sak = 0;
        if (!st25r_nfca_select_uid(uid, sak) || uid.size() < 4) {
            if (error) *error = "nested: card select failed";
            set_rf_field(false);
            return false;
        }
        const std::string selected_uid = hex_compact(uid.data(), uid.size());
        const uint8_t tail4[4] = {uid[uid.size() - 4], uid[uid.size() - 3],
                                  uid[uid.size() - 2], uid[uid.size() - 1]};
        plan.uid = array_to32(tail4);
        plan.sak = sak;
        plan.sector_count = mfc_sector_count_from_sak_tag(sak, tag_hint);

        std::vector<std::array<uint8_t, 6>> auth_keys = mfc_default_keys();
        append_external_mfc_keys(auth_keys, key_hex_list);

        auto try_auth = [&](uint8_t cmd, int trailer, const std::array<uint8_t, 6> &k) -> bool {
            std::vector<uint8_t> su;
            uint8_t ss = 0;
            if (!st25r_nfca_select_uid(su, ss)) return false;
            if (hex_compact(su.data(), su.size()) != selected_uid) return false;
            Crypto1Local c;
            return st25r_mfc_authenticate(cmd, static_cast<uint8_t>(trailer), k, su, c);
        };

        bool have_anchor = false;
        plan.sectors.resize(static_cast<size_t>(plan.sector_count));
        for (int s = 0; s < plan.sector_count; ++s) {
            NestedTargetSector &ts = plan.sectors[static_cast<size_t>(s)];
            ts.sector = s;
            ts.trailer_block = mfc_sector_trailer_block(s);
            for (const auto &k : auth_keys) {
                if (!ts.key_a_known && try_auth(0x60, ts.trailer_block, k)) {
                    ts.key_a_known = true;
                    ts.key_a = k;
                    if (!have_anchor) {
                        have_anchor = true;
                        plan.known_block = ts.trailer_block;
                        plan.known_key = k;
                        plan.known_cmd = 0x60;
                    }
                }
                if (!ts.key_b_known && try_auth(0x61, ts.trailer_block, k)) {
                    ts.key_b_known = true;
                    ts.key_b = k;
                    if (!have_anchor) {
                        have_anchor = true;
                        plan.known_block = ts.trailer_block;
                        plan.known_key = k;
                        plan.known_cmd = 0x61;
                    }
                }
                if (ts.key_a_known && ts.key_b_known) break;
            }
        }

        set_rf_field(false);
        if (!have_anchor) {
            if (error) *error = "nested: no known key to anchor from (dictionary exhausted)";
            return false;
        }
        plan.valid = true;
        return true;
    }

    // Confirm a candidate key by a real authentication to `block`.
    bool mfc_try_key(int block, const std::array<uint8_t, 6> &key, uint8_t auth_cmd)
    {
        if (fd_ < 0) return false;
        std::vector<uint8_t> su;
        uint8_t ss = 0;
        if (!st25r_nfca_select_uid(su, ss)) { set_rf_field(false); return false; }
        Crypto1Local c;
        const bool ok = st25r_mfc_authenticate(auth_cmd, static_cast<uint8_t>(block), key, su, c);
        set_rf_field(false);
        return ok;
    }
#endif  // __linux__

    // Per-sector key-recovery result from a MIFARE Classic dump, so the caller
    // can show the user exactly which sectors were opened and with which key.
    struct MfcSectorKey {
        int sector = 0;
        bool opened = false;
        uint8_t auth_cmd = 0x60;            // 0x60 = key A, 0x61 = key B
        std::array<uint8_t, 6> key{};       // the key that opened the sector
        int blocks_read = 0;
        int blocks_total = 0;
    };

    // Key-authenticated MIFARE Classic dump over the SPI ST25R3916 (software
    // crypto1). Probes each sector with the default + user key dictionary, then
    // reads every block of the sectors whose key was found. Blocks that cannot
    // be authenticated/read are returned as 16 zero bytes so the block index
    // layout stays stable for the UI. Returns true if at least one block read.
    // When out_keys is non-null it receives one entry per sector describing
    // whether it opened and with which key/key-type.
    bool scan_and_dump_mfc(const std::vector<std::string> *key_hex_list,
                           const std::string &tag_hint,
                           I2cCardInfo *out_info,
                           std::vector<std::vector<uint8_t>> *out_blocks,
                           std::string *error,
                           std::vector<MfcSectorKey> *out_keys = nullptr)
    {
#if defined(__linux__)
        if (fd_ < 0) {
            if (error) *error = "SPI device not open";
            return false;
        }
        QuietLog quiet(*this);  // suppress per-SPI-frame spam; keep MFC-AUTH/MFC-READ/MFC-DUMP events

        std::vector<uint8_t> uid;
        uint8_t sak = 0;
        if (!st25r_nfca_select_uid(uid, sak) || uid.empty()) {
            if (error) *error = "MFC select failed";
            set_rf_field(false);
            return false;
        }

        const std::string selected_uid = hex_compact(uid.data(), uid.size());

        auto uid_colon = [](const std::vector<uint8_t> &u) {
            std::string s;
            char hb[4];
            for (size_t i = 0; i < u.size(); ++i) {
                std::snprintf(hb, sizeof(hb), "%02X", u[i]);
                if (i) s += ':';
                s += hb;
            }
            return s;
        };

        const int sector_count = mfc_sector_count_from_sak_tag(sak, tag_hint);
        const int block_count = (sector_count == 40) ? 256 : (sector_count == 5 ? 20 : 64);
        const char *proto = (sector_count == 40) ? "MFC4K" : (sector_count == 5 ? "MFCMini" : "MFC1K");

        if (out_info) {
            out_info->valid = true;
            out_info->protocol = proto;
            out_info->uid = uid_colon(uid);
            char sb[4];
            std::snprintf(sb, sizeof(sb), "%02X", sak);
            out_info->sak_hex = sb;
        }

        if (!out_blocks) {
            set_rf_field(false);
            return true;  // detect only
        }

        std::vector<std::array<uint8_t, 6>> auth_keys = mfc_default_keys();
        append_external_mfc_keys(auth_keys, key_hex_list);

        auto select_same_card = [&]() -> bool {
            std::vector<uint8_t> su;
            uint8_t ss = 0;
            if (!st25r_nfca_select_uid(su, ss)) return false;
            return hex_compact(su.data(), su.size()) == selected_uid;
        };

        auto authenticate_after_select = [&](uint8_t auth_cmd,
                                             int trailer_block,
                                             const std::array<uint8_t, 6> &key,
                                             Crypto1Local &crypto) -> bool {
            std::vector<uint8_t> su;
            uint8_t ss = 0;
            if (!st25r_nfca_select_uid(su, ss)) return false;
            if (hex_compact(su.data(), su.size()) != selected_uid) return false;
            return st25r_mfc_authenticate(auth_cmd, static_cast<uint8_t>(trailer_block), key, su, crypto);
        };

        struct SectorAuthPlan {
            bool valid = false;
            uint8_t auth_cmd = 0x60;
            std::array<uint8_t, 6> key{};
        };
        std::vector<SectorAuthPlan> sector_auth(static_cast<size_t>(sector_count));

        bool any_auth_ok = false;
        int first_failed_sector = -1;

        // Phase 1: probe keys per sector.
        for (int sector = 0; sector < sector_count; ++sector) {
            const int trailer_block = mfc_sector_trailer_block(sector);
            for (const auto &k : auth_keys) {
                Crypto1Local probe;
                if (authenticate_after_select(0x60, trailer_block, k, probe)) {
                    sector_auth[static_cast<size_t>(sector)] = {true, 0x60, k};
                    any_auth_ok = true;
                    break;
                }
                if (authenticate_after_select(0x61, trailer_block, k, probe)) {
                    sector_auth[static_cast<size_t>(sector)] = {true, 0x61, k};
                    any_auth_ok = true;
                    break;
                }
            }
            if (!sector_auth[static_cast<size_t>(sector)].valid && first_failed_sector < 0) {
                first_failed_sector = sector;
            }
        }

        {
            auto &hexlog = NfcHexLog::get();
            int authed = 0;
            for (int s = 0; s < sector_count; ++s)
                if (sector_auth[static_cast<size_t>(s)].valid) ++authed;
            char msg[72];
            std::snprintf(msg, sizeof(msg), "P1: %d/%d sectors authed (%s)", authed, sector_count, proto);
            hexlog.log_event("MFC-DUMP", msg);
        }

        out_blocks->assign(static_cast<size_t>(block_count), std::vector<uint8_t>(16, 0x00));
        bool any_block_ok = false;

        if (out_keys) {
            out_keys->clear();
            out_keys->resize(static_cast<size_t>(sector_count));
        }

        // Phase 2: read every block of each authenticated sector.
        for (int sector = 0; sector < sector_count; ++sector) {
            const auto &plan = sector_auth[static_cast<size_t>(sector)];
            const int first_block = mfc_sector_first_block(sector);
            const int sector_blocks = mfc_sector_block_count(sector);
            const int trailer_block = mfc_sector_trailer_block(sector);

            if (out_keys) {
                MfcSectorKey &sk = (*out_keys)[static_cast<size_t>(sector)];
                sk.sector = sector;
                sk.blocks_total = sector_blocks;
                if (plan.valid) {
                    sk.opened = true;
                    sk.auth_cmd = plan.auth_cmd;
                    sk.key = plan.key;
                }
            }

            if (!plan.valid) continue;

            Crypto1Local crypto;
            if (!authenticate_after_select(plan.auth_cmd, trailer_block, plan.key, crypto)) {
                char m[48];
                std::snprintf(m, sizeof(m), "P2 sector %d: reauth FAIL", sector);
                NfcHexLog::get().log_event("MFC-DUMP", m);
                continue;
            }

            int read_ok = 0;
            for (int i = 0; i < sector_blocks; ++i) {
                const int block = first_block + i;
                std::array<uint8_t, 16> data{};
                if (st25r_mfc_read_block(crypto, static_cast<uint8_t>(block), data)) {
                    if (block >= 0 && block < block_count) {
                        (*out_blocks)[static_cast<size_t>(block)].assign(data.begin(), data.end());
                        any_block_ok = true;
                        ++read_ok;
                    }
                }
            }

            // Patch the recovered key into the sector trailer so the dump the
            // user sees and saves carries it. MIFARE masks key A on read (and
            // often key B), returning zeros; writing the known key into its
            // slot is pure information gain. Key A -> bytes 0..5, key B ->
            // bytes 10..15.
            if (trailer_block >= 0 && trailer_block < block_count) {
                auto &tr = (*out_blocks)[static_cast<size_t>(trailer_block)];
                if (tr.size() == 16) {
                    const int off = (plan.auth_cmd == 0x61) ? 10 : 0;
                    for (int b = 0; b < 6; ++b) tr[static_cast<size_t>(off + b)] = plan.key[static_cast<size_t>(b)];
                }
            }

            if (out_keys) (*out_keys)[static_cast<size_t>(sector)].blocks_read = read_ok;
            {
                char m[56];
                std::snprintf(m, sizeof(m), "P2 sector %d: read %d/%d blocks", sector, read_ok, sector_blocks);
                NfcHexLog::get().log_event("MFC-DUMP", m);
            }
        }

        set_rf_field(false);

        {
            char m[64];
            std::snprintf(m, sizeof(m), "DUMP done: auth_ok=%d block_ok=%d",
                          any_auth_ok ? 1 : 0, any_block_ok ? 1 : 0);
            NfcHexLog::get().log_event("MFC-DUMP", m);
        }

        if (!any_block_ok) {
            if (error) {
                if (!any_auth_ok) {
                    char msg[96];
                    if (first_failed_sector >= 0) {
                        std::snprintf(msg, sizeof(msg),
                                      "MFC auth failed on sector %d (default/known keys exhausted)",
                                      first_failed_sector);
                    } else {
                        std::snprintf(msg, sizeof(msg), "MFC auth failed (default/known keys exhausted)");
                    }
                    *error = msg;
                } else {
                    *error = "MFC read failed after auth";
                }
            }
            return false;
        }
        return true;
#else
        if (error) *error = "SPI not supported";
        return false;
#endif
    }

    static std::vector<std::array<uint8_t, 6>> mfc_default_keys()
    {
        return {
            {{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}},
            {{0x00, 0x00, 0x00, 0x00, 0x00, 0x00}},
            {{0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5}},
            {{0xA5, 0xA4, 0xA3, 0xA2, 0xA1, 0xA0}},
            {{0x89, 0xEC, 0xA9, 0x7F, 0x8C, 0x2A}},
            {{0x5C, 0x8F, 0xF9, 0x99, 0x0D, 0xA2}},
            {{0x75, 0xCC, 0xB5, 0x9C, 0x9B, 0xED}},
            {{0xD0, 0x1A, 0xFE, 0xEB, 0x89, 0x0A}},
            {{0x4B, 0x79, 0x1B, 0xEA, 0x7B, 0xCC}},
            {{0x26, 0x12, 0xC6, 0xDE, 0x84, 0xCA}},
            {{0x70, 0x7B, 0x11, 0xFC, 0x14, 0x81}},
            {{0x03, 0xF9, 0x06, 0x76, 0x46, 0xAE}},
            {{0x23, 0x52, 0xC5, 0xB5, 0x6D, 0x85}},
            {{0xD3, 0xF7, 0xD3, 0xF7, 0xD3, 0xF7}},
            {{0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5}},
            {{0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5}},
            {{0xD0, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5}},
            {{0x4D, 0x3A, 0x99, 0xC3, 0x51, 0xDD}},
            {{0x1A, 0x98, 0x2C, 0x7E, 0x45, 0x9A}},
            {{0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF}},
            {{0xFA, 0xFA, 0xFA, 0xFA, 0xFA, 0xFA}},
            {{0xFB, 0xFB, 0xFB, 0xFB, 0xFB, 0xFB}},
        };
    }

    // ───────────────────────────────────────────────────────────────────────
    //  NFC-A listener / card-emulation sniffer (MFKey32v2 nonce collection)
    //
    //  Ported from the I2C NFC Unit driver (same ST25R3916/B silicon). Puts the
    //  transceiver into passive NFC-A target mode so a MIFARE Classic reader
    //  authenticates against the emulated card; the reader's AUTH command
    //  (0x60/0x61 + block) is answered with a weak PRNG nonce and the reader's
    //  {nr, ar} response is captured for offline mfkey32v2 cracking.
    //
    //  Only the NFC-A path is ported (MFKey is NFC-A only). Bus primitives are
    //  mapped to the SPI driver: mfc_direct_cmd()=OP_DIRECT, modify_reg_bits()=
    //  change-bits, write_spaceb()=Space-B, spi_transfer([0xA0,...])=PT memory.
    // ───────────────────────────────────────────────────────────────────────
public:
    // Start NFC-A listener mode with the given emulated UID (4 bytes), ATQA and
    // SAK. Returns true once the passive target is armed.
    bool sniff_start_listener_a(const std::vector<uint8_t> &uid,
                                uint16_t atqa,
                                uint8_t sak,
                                bool keep_auto_collision = false)
    {
#if defined(__linux__)
        if (!is_open()) return false;
        if (!(uid.size() == 4 || uid.size() == 7)) return false;

        sniff_stop_listener();

        mfc_direct_cmd(0xD6);  // ADJUST_REGULATORS
        delay_ms(5);

        if (!write_reg(0x08, 0x5C)) return false;
        if (!write_reg(0x2A, 0x13)) return false;
        if (!write_reg(0x2B, 0x02)) return false;
        if (!modify_reg_bits(0x02, 0x03, 0x00)) return false;
        if (!write_reg(0x29, 0x5F)) return false;       // passive target modulation
        (void)write_spaceb(0x05, 0x40);                 // EMD suppression on first bits

        if (!modify_reg_bits(0x12, 0x00, 0xE0)) return false;
        if (!modify_reg_bits(0x12, 0x08, 0x00)) return false;
        if (!write_reg(0x0F, 0x04)) return false;       // ~100us mask-receive timer

        if (!modify_reg_bits(0x05, 0x00, 0xE0)) return false; // 14443-A parity on, NFC-F off

        write_reg(0x26, 0x00);
        write_reg(0x27, 0xFF);
        write_spaceb(0x30, 0x00);
        write_spaceb(0x31, 0x00);
        write_spaceb(0x32, 0x00);
        write_spaceb(0x33, 0x00);

        // PT_MEMORY_A layout (15 bytes): raw uid, padding, ATQA lo/hi, SAK CL1-3.
        uint8_t pt_mem_a[15] = {0};
        if (uid.size() == 7) {
            std::memcpy(pt_mem_a, uid.data(), 7);
            pt_mem_a[10] = static_cast<uint8_t>(atqa & 0xFF);
            pt_mem_a[11] = static_cast<uint8_t>((atqa >> 8) & 0xFF);
            pt_mem_a[12] = static_cast<uint8_t>(sak | 0x04u);
            pt_mem_a[13] = static_cast<uint8_t>(sak & ~0x04u);
            pt_mem_a[14] = static_cast<uint8_t>(sak & ~0x04u);
        } else {
            std::memcpy(pt_mem_a, uid.data(), 4);
            pt_mem_a[10] = static_cast<uint8_t>(atqa & 0xFF);
            pt_mem_a[11] = static_cast<uint8_t>((atqa >> 8) & 0xFF);
            pt_mem_a[12] = static_cast<uint8_t>(sak & ~0x04u);
            pt_mem_a[13] = static_cast<uint8_t>(sak & ~0x04u);
            pt_mem_a[14] = static_cast<uint8_t>(sak & ~0x04u);
        }

        if (!modify_reg_bits(0x02, 0xC0u, 0x00u)) return false;  // en | rx_en
        delay_ms(5);

        const uint8_t uid_bits = (uid.size() == 7) ? 0x10 : 0x00;
        if (!modify_reg_bits(0x0A, uid_bits, static_cast<uint8_t>(0x30 & ~uid_bits))) return false;
        delay_ms(5);

        if (!sniff_write_pt_memory_a(pt_mem_a, sizeof(pt_mem_a))) return false;
        delay_ms(2);

        mfc_direct_cmd(0xD1);  // UNMASK_RECEIVE_DATA
        sniff_running_ = true;
        sniff_target_active_ = false;
        sniff_wakeup_ = false;
        sniff_data_flag_ = false;
        sniff_active_idle_ticks_ = 0;
        sniff_bitrate_ = 0xFF;
        sniff_irq_latch_ = 0;
        sniff_mode_f_ = false;
        sniff_keep_auto_collision_ = keep_auto_collision;

        return sniff_listener_enter_off();
#else
        (void)uid; (void)atqa; (void)sak; (void)keep_auto_collision;
        return false;
#endif
    }

    bool sniff_stop_listener()
    {
#if defined(__linux__)
        if (!is_open()) return false;
        sniff_running_ = false;
        sniff_target_active_ = false;
        sniff_wakeup_ = false;
        sniff_data_flag_ = false;
        sniff_active_idle_ticks_ = 0;
        sniff_bitrate_ = 0xFF;
        sniff_irq_latch_ = 0;
        sniff_mode_f_ = false;
        sniff_state_ = SniffState::Off;

        mfc_direct_cmd(0xC2);                 // STOP_ALL_ACTIVITIES
        modify_reg_bits(0x08, 0x0D, 0x00);    // restore passive-target defaults
        write_reg(0x03, 0x00);                // mode off
        write_reg(0x02, 0x80);                // oscillator on, RF off
        mfc_direct_cmd(0xD0);                 // MASK_RECEIVE_DATA
        mfc_direct_cmd(0xDB);                 // CLEAR_FIFO
        st25r_clear_irq_regs();
        return true;
#else
        return false;
#endif
    }

    bool sniff_listener_running() const { return sniff_running_; }

    bool sniff_init_reader() { return st25r_init_nfca_reader(); }

    // Poll one listener frame. Output excludes trailing CRC_A when present.
    bool sniff_poll_listener_frame(std::vector<uint8_t> &frame, int timeout_ms = 20)
    {
#if defined(__linux__)
        frame.clear();
        if (!is_open() || !sniff_running_) return false;
        QuietLog quiet(*this);  // suppress per-SPI-frame spam; keep MFKEY-SPI/nonce events

        const auto start = std::chrono::steady_clock::now();
        while (true) {
            const SniffState state_before = sniff_state_;
            switch (sniff_state_) {
            case SniffState::Off:    sniff_listener_update_off();         break;
            case SniffState::Idle:   sniff_listener_update_idle(frame);   break;
            case SniffState::Ready:  sniff_listener_update_ready();       break;
            case SniffState::Active: if (sniff_listener_update_active(frame)) return true; break;
            case SniffState::Halt:   sniff_listener_update_halt();        break;
            }

            if (!frame.empty()) return true;

            const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now() - start).count();
            if (elapsed >= timeout_ms) break;
            if (sniff_state_ != state_before ||
                sniff_state_ == SniffState::Ready ||
                sniff_state_ == SniffState::Active) {
                continue;
            }
            std::this_thread::sleep_for(std::chrono::microseconds(100));
        }
        return false;
#else
        (void)frame; (void)timeout_ms;
        return false;
#endif
    }

    // Send one listener response frame with CRC auto-appended by the ST25R3916.
    bool sniff_send_listener_frame(const uint8_t *tx, uint8_t tx_len)
    {
#if defined(__linux__)
        if (!is_open() || !sniff_running_) return false;
        if (sniff_state_ != SniffState::Active) return false;
        if (!tx || tx_len == 0) return false;
        QuietLog quiet(*this);  // suppress per-SPI-frame spam; keep MFKEY-SPI/nonce events

        mfc_direct_cmd(0xDB);  // CLEAR_FIFO
        if (!st25r_fifo_write(tx, tx_len)) return false;
        st25r_set_ntx(tx_len, 0);
        { uint8_t dummy = 0; st25r_read_reg(0x1A, dummy); }
        if (!mfc_direct_cmd(0xC4)) return false;  // TRANSMIT_WITH_CRC
        (void)st25r_wait_irq(0x08, 25);           // TXE best effort
        return true;
#else
        (void)tx; (void)tx_len;
        return false;
#endif
    }

private:
    enum class SniffState { Off, Idle, Ready, Active, Halt };

    SniffState sniff_state_ = SniffState::Off;
    bool     sniff_running_ = false;
    bool     sniff_target_active_ = false;
    bool     sniff_wakeup_ = false;
    bool     sniff_data_flag_ = false;
    int      sniff_active_idle_ticks_ = 0;
    uint8_t  sniff_bitrate_ = 0xFF;
    uint32_t sniff_irq_latch_ = 0;
    uint32_t sniff_irq_mask_ = 0xFFFFFFFFu;
    bool     sniff_mode_f_ = false;
    bool     sniff_keep_auto_collision_ = false;

    // 32-bit IRQ layout: [main<<24 | timer<<16 | error<<8 | target]
    static constexpr uint32_t SNF_I_OSC32     = (0x80u << 24);
    static constexpr uint32_t SNF_I_RXS32     = (0x20u << 24);
    static constexpr uint32_t SNF_I_RXE32     = (0x10u << 24);
    static constexpr uint32_t SNF_I_EON32     = (0x10u << 16);
    static constexpr uint32_t SNF_I_EOF32     = (0x08u << 16);
    static constexpr uint32_t SNF_I_NFCT32    = (0x01u << 16);
    static constexpr uint32_t SNF_I_CRC32     = (0x80u << 8);
    static constexpr uint32_t SNF_I_PAR32     = (0x40u << 8);
    static constexpr uint32_t SNF_I_ERR232    = (0x20u << 8);
    static constexpr uint32_t SNF_I_ERR132    = (0x10u << 8);
    static constexpr uint32_t SNF_I_RXE_PTA32 = 0x10u;
    static constexpr uint32_t SNF_I_WU_F32    = 0x08u;
    static constexpr uint32_t SNF_I_WU_AX32   = 0x02u;
    static constexpr uint32_t SNF_I_WU_A32    = 0x01u;

    static constexpr uint8_t SNF_MODE_LISTEN_NFCA = 0x88;  // targ | (0x01 << 3)

    static constexpr uint32_t SNF_LISTENER_MODE_IRQ =
        SNF_I_WU_A32 | SNF_I_WU_AX32 | SNF_I_WU_F32 | SNF_I_RXE_PTA32;
    static constexpr uint32_t SNF_LISTENER_DEFAULT_IRQ =
        SNF_I_NFCT32 | SNF_I_RXS32 | SNF_I_EON32 | SNF_I_EOF32 |
        SNF_I_CRC32 | SNF_I_ERR132 | SNF_I_ERR232 | SNF_I_PAR32;

    bool sniff_write_pt_memory_a(const uint8_t *data, uint8_t len)
    {
        if (!data || len == 0 || len > 15) return false;
        uint8_t tx[16] = {0};
        uint8_t rx[16] = {0};
        tx[0] = 0xA0;  // OP_LOAD_PT_MEMORY_A_CONFIG
        std::memcpy(tx + 1, data, len);
        return spi_transfer(tx, rx, static_cast<size_t>(len) + 1);
    }

    uint32_t sniff_read_irq32()
    {
        uint8_t m = 0, t = 0, e = 0, p = 0;
        if (!st25r_read_reg(0x1A, m)) return 0;
        if (!st25r_read_reg(0x1B, t)) return 0;
        if (!st25r_read_reg(0x1C, e)) return 0;
        if (!st25r_read_reg(0x1D, p)) return 0;
        return (static_cast<uint32_t>(m) << 24) | (static_cast<uint32_t>(t) << 16) |
               (static_cast<uint32_t>(e) << 8) | static_cast<uint32_t>(p);
    }

    bool sniff_read_mask_interrupts(uint32_t &value)
    {
        uint8_t main = 0, timer = 0, err = 0, pta = 0;
        if (!st25r_read_reg(0x16, main)) return false;
        if (!st25r_read_reg(0x17, timer)) return false;
        if (!st25r_read_reg(0x18, err)) return false;
        if (!st25r_read_reg(0x19, pta)) return false;
        value = (static_cast<uint32_t>(main) << 24) | (static_cast<uint32_t>(timer) << 16) |
                (static_cast<uint32_t>(err) << 8) | static_cast<uint32_t>(pta);
        return true;
    }

    bool sniff_write_mask_interrupts(uint32_t value)
    {
        const bool ok = st25r_write_reg(0x16, static_cast<uint8_t>((value >> 24) & 0xFF)) &&
                        st25r_write_reg(0x17, static_cast<uint8_t>((value >> 16) & 0xFF)) &&
                        st25r_write_reg(0x18, static_cast<uint8_t>((value >> 8) & 0xFF)) &&
                        st25r_write_reg(0x19, static_cast<uint8_t>(value & 0xFF));
        if (ok) sniff_irq_mask_ = value;
        return ok;
    }

    bool sniff_enable_interrupts(uint32_t mask_bits)
    {
        uint32_t current = sniff_irq_mask_;
        if (current == 0xFFFFFFFFu) (void)sniff_read_mask_interrupts(current);
        return sniff_write_mask_interrupts(current & ~mask_bits);
    }

    bool sniff_disable_interrupts(uint32_t mask_bits)
    {
        uint32_t current = sniff_irq_mask_;
        if (current == 0xFFFFFFFFu) (void)sniff_read_mask_interrupts(current);
        return sniff_write_mask_interrupts(current | mask_bits);
    }

    uint32_t sniff_take_irq(uint32_t mask_bits)
    {
        const uint32_t latest = sniff_read_irq32();
        if (latest) sniff_irq_latch_ |= latest;
        const uint32_t hit = sniff_irq_latch_ & mask_bits;
        if (hit) sniff_irq_latch_ &= ~hit;
        return hit;
    }

    bool sniff_is_extra_field()
    {
        uint8_t v = 0;
        return st25r_read_reg(0x31, v) && ((v & 0x40u) != 0);
    }

    bool sniff_listener_enter_off()
    {
        if (!is_open()) return false;
        sniff_state_ = SniffState::Off;
        sniff_target_active_ = false;
        sniff_wakeup_ = false;
        sniff_data_flag_ = false;
        sniff_active_idle_ticks_ = 0;
        sniff_bitrate_ = 0xFF;

        mfc_direct_cmd(0xC2);                 // STOP_ALL_ACTIVITIES
        modify_reg_bits(0x02, 0x03, 0x00);    // external field detector auto mode
        modify_reg_bits(0x02, 0x40, 0x00);    // set rx_en
        modify_reg_bits(0x08, 0x00, 0x01);    // enable auto response for NFC-A
        mfc_direct_cmd(0xCD);                 // GO_TO_SENSE
        modify_reg_bits(0x05, 0x00, 0x20);    // clear nfc_f0

        sniff_write_mask_interrupts(0xFFFFFFFFu);
        st25r_clear_irq_regs();
        sniff_enable_interrupts(SNF_I_OSC32 | SNF_LISTENER_DEFAULT_IRQ | SNF_LISTENER_MODE_IRQ);

        modify_reg_bits(0x0A, 0x80, 0x00);    // set no_crc_rx
        modify_reg_bits(0x03, 0xC8, 0x30);    // NFC-A target config

        if (sniff_is_extra_field()) return sniff_listener_enter_idle();
        modify_reg_bits(0x02, 0xC0, 0x00);    // keep osc/rx on
        return true;
    }

    bool sniff_listener_enter_idle()
    {
        if (!is_open()) return false;
        uint8_t op = 0, aux = 0;
        sniff_state_ = SniffState::Idle;
        sniff_target_active_ = false;
        sniff_data_flag_ = false;
        sniff_active_idle_ticks_ = 0;

        if (st25r_read_reg(0x02, op) && ((op & 0x80u) == 0)) {
            modify_reg_bits(0x02, 0xC0, 0x00);  // set en | rx_en
            if (st25r_read_reg(0x31, aux) && ((aux & 0x10u) == 0)) {
                if ((st25r_wait_irq(0x80, 1000) & 0x80u) == 0) {
                    return sniff_listener_enter_off();
                }
            }
        } else {
            (void)sniff_take_irq(SNF_I_OSC32);
        }

        modify_reg_bits(0x0A, 0x80, 0x00);    // set no_crc_rx
        modify_reg_bits(0x08, 0x00, 0x01);    // enable auto response for NFC-A
        mfc_direct_cmd(0xCD);                 // GO_TO_SENSE
        mfc_direct_cmd(0xDB);                 // CLEAR_FIFO
        mfc_direct_cmd(0xD1);                 // UNMASK_RECEIVE_DATA
        sniff_wakeup_ = false;
        return true;
    }

    bool sniff_listener_enter_ready()
    {
        if (!is_open()) return false;
        sniff_state_ = SniffState::Ready;
        sniff_data_flag_ = false;
        sniff_target_active_ = false;

        if (sniff_take_irq(SNF_I_EOF32)) return sniff_listener_enter_off();

        modify_reg_bits(0x0A, 0x00, 0x80);    // clear no_crc_rx
        if (sniff_bitrate_ <= 2) {
            const uint8_t br = sniff_bitrate_ & 0x03u;
            write_reg(0x04, static_cast<uint8_t>((br << 4) | br));
        }
        modify_reg_bits(0x02, 0x00, 0x04);    // clear wakeup bit
        write_reg(0x03, SNF_MODE_LISTEN_NFCA);
        return true;
    }

    bool sniff_listener_enter_active()
    {
        if (!is_open()) return false;
        sniff_state_ = SniffState::Active;
        sniff_target_active_ = true;
        sniff_data_flag_ = false;
        sniff_active_idle_ticks_ = 0;

        modify_reg_bits(0x08, 0x01, 0x00);    // disable auto response for NFC-A
        (void)sniff_take_irq(SNF_I_PAR32 | SNF_I_CRC32 | SNF_I_ERR232 | SNF_I_ERR132);
        sniff_enable_interrupts(SNF_I_RXE32);
        return true;
    }

    bool sniff_listener_enter_halt()
    {
        if (!is_open()) return false;
        sniff_state_ = SniffState::Halt;
        sniff_target_active_ = false;
        sniff_data_flag_ = false;
        sniff_active_idle_ticks_ = 0;

        modify_reg_bits(0x08, 0x00, 0x01);    // enable auto response for NFC-A
        mfc_direct_cmd(0xCE);                 // GO_TO_SLEEP
        modify_reg_bits(0x03, 0xC8, 0x30);
        modify_reg_bits(0x05, 0x00, 0x20);    // clear nfc_f0
        mfc_direct_cmd(0xD1);                 // UNMASK_RECEIVE_DATA
        sniff_write_mask_interrupts(0xFFFFFFFFu);
        sniff_enable_interrupts(SNF_LISTENER_DEFAULT_IRQ | SNF_LISTENER_MODE_IRQ);

        if (!sniff_is_extra_field()) return sniff_listener_enter_off();
        return true;
    }

    bool sniff_listener_update_off()
    {
        if (sniff_take_irq(SNF_I_EON32) & SNF_I_EON32) {
            return sniff_listener_enter_idle();
        }
        return true;
    }

    bool sniff_listener_update_idle(std::vector<uint8_t> &frame)
    {
        frame.clear();
        uint32_t irq32 = sniff_take_irq(SNF_I_NFCT32 | SNF_I_RXE32 | SNF_I_EOF32 | SNF_I_RXE_PTA32);
        if (!irq32) return true;

        if (irq32 & SNF_I_NFCT32) {
            uint8_t br = 0;
            if (st25r_read_reg(0x24, br)) {
                br = static_cast<uint8_t>((br >> 4) & 0x03);
                if (br > 2) br = 2;
                sniff_bitrate_ = br;
            }
        }

        if ((irq32 & SNF_I_EOF32) && !sniff_data_flag_) {
            uint16_t fifo_cnt = 0;
            if (st25r_read_fifo_count(fifo_cnt) && fifo_cnt > 0) {
                uint8_t raw[16] = {0};
                const uint16_t to_read = std::min<uint16_t>(fifo_cnt, sizeof(raw));
                if (st25r_fifo_read(raw, static_cast<uint8_t>(to_read))) {
                    if ((to_read > 0) && (raw[0] == 0x26u || raw[0] == 0x52u)) {
                        sniff_bitrate_ = 0;
                        mfc_direct_cmd(0xDB);  // CLEAR_FIFO
                        mfc_direct_cmd(0xD1);  // UNMASK_RECEIVE_DATA
                        return sniff_listener_enter_ready();
                    }
                    if (to_read > 0) {
                        const uint16_t use_len = (to_read > 2) ? static_cast<uint16_t>(to_read - 2) : to_read;
                        if (use_len > 0) {
                            frame.assign(raw, raw + use_len);
                            sniff_data_flag_ = true;
                            mfc_direct_cmd(0xDB);
                            mfc_direct_cmd(0xD1);
                            (void)sniff_listener_enter_active();
                            return true;
                        }
                    }
                }
            }
            mfc_direct_cmd(0xDB);  // CLEAR_FIFO
            mfc_direct_cmd(0xD1);  // UNMASK_RECEIVE_DATA
            return true;
        }

        if ((irq32 & SNF_I_RXE32) && sniff_bitrate_ != 0xFF) {
            irq32 |= sniff_take_irq(SNF_I_RXE32 | SNF_I_EOF32 | SNF_I_CRC32 | SNF_I_PAR32 |
                                    SNF_I_ERR232 | SNF_I_ERR132);
            if (irq32 & (SNF_I_CRC32 | SNF_I_PAR32 | SNF_I_ERR132)) {
                mfc_direct_cmd(0xDB);
                mfc_direct_cmd(0xD1);
                modify_reg_bits(0x02, 0x00, 0x08);  // clear tx_en
                return true;
            }
            uint16_t fifo_cnt = 0;
            if (st25r_read_fifo_count(fifo_cnt) && fifo_cnt > 0) {
                uint8_t raw[96] = {0};
                const uint16_t to_read = std::min<uint16_t>(fifo_cnt, sizeof(raw));
                if (st25r_fifo_read(raw, static_cast<uint8_t>(to_read))) {
                    const uint16_t use_len = (to_read > 2) ? static_cast<uint16_t>(to_read - 2) : to_read;
                    sniff_data_flag_ = (use_len > 0);
                }
            }
        }

        if ((irq32 & SNF_I_RXE_PTA32) && sniff_bitrate_ == 0) {
            uint8_t pta = 0;
            if (st25r_read_reg(0x21, pta) && ((pta & 0x0Fu) > 0x01u)) {
                return sniff_listener_enter_ready();
            }
        }

        return true;
    }

    bool sniff_listener_update_ready()
    {
        const uint32_t wake_irq = sniff_wakeup_ ? SNF_I_WU_AX32 : SNF_I_WU_A32;
        uint32_t irq32 = sniff_take_irq(SNF_I_EOF32 | wake_irq);
        if (!irq32) return true;

        if (irq32 & SNF_I_EOF32) {
            mfc_direct_cmd(0xDB);
            mfc_direct_cmd(0xD1);
            return sniff_listener_enter_idle();
        }
        if (irq32 & (SNF_I_WU_A32 | SNF_I_WU_AX32)) {
            if (sniff_keep_auto_collision_) return true;
            return sniff_listener_enter_active();
        }
        return true;
    }

    bool sniff_listener_update_active(std::vector<uint8_t> &frame)
    {
        frame.clear();
        uint32_t irq32 = sniff_take_irq(SNF_I_EOF32 | SNF_I_RXE32);
        if (!irq32) return false;

        if (irq32 & SNF_I_RXE32) {
            irq32 |= sniff_take_irq(SNF_I_PAR32 | SNF_I_CRC32 | SNF_I_ERR232 | SNF_I_ERR132);
            uint16_t fifo_cnt = 0;
            if (!st25r_read_fifo_count(fifo_cnt) || fifo_cnt == 0) return false;

            const bool bad_frame =
                ((irq32 & (SNF_I_PAR32 | SNF_I_CRC32 | SNF_I_ERR132 | SNF_I_ERR232)) || fifo_cnt <= 2);
            if (bad_frame) {
                uint8_t raw[96] = {0};
                const uint16_t to_read = std::min<uint16_t>(fifo_cnt, sizeof(raw));
                (void)st25r_fifo_read(raw, static_cast<uint8_t>(to_read));
                mfc_direct_cmd(0xDB);
                mfc_direct_cmd(0xD1);
                if (sniff_wakeup_) (void)sniff_listener_enter_halt();
                else               (void)sniff_listener_enter_idle();
                return false;
            }

            const uint16_t payload_len = static_cast<uint16_t>(fifo_cnt - 2);
            const uint16_t to_read = std::min<uint16_t>(payload_len, 96);
            uint8_t raw[96] = {0};
            if (st25r_fifo_read(raw, static_cast<uint8_t>(to_read))) {
                sniff_data_flag_ = true;
                frame.assign(raw, raw + to_read);
                if (!frame.empty()) return true;
            }
        }

        if (irq32 & SNF_I_EOF32) {
            (void)sniff_listener_enter_off();
            return false;
        }
        return false;
    }

    bool sniff_listener_update_halt()
    {
        uint32_t irq32 = sniff_take_irq(SNF_I_NFCT32 | SNF_I_RXE32 | SNF_I_EOF32 | SNF_I_RXE_PTA32);
        if (!irq32) return true;

        if ((irq32 & SNF_I_NFCT32) && sniff_bitrate_ == 0xFF) {
            uint8_t br = 0;
            if (st25r_read_reg(0x24, br)) {
                br = static_cast<uint8_t>((br >> 4) & 0x03);
                if (br > 2) br = 2;
                sniff_bitrate_ = br;
            }
        }
        if (irq32 & SNF_I_EOF32) return sniff_listener_enter_off();
        if ((irq32 & SNF_I_RXE32) && sniff_bitrate_ != 0xFF) {
            mfc_direct_cmd(0xDB);
            mfc_direct_cmd(0xD1);
            return true;
        }
        if ((irq32 & SNF_I_RXE_PTA32) && sniff_bitrate_ == 0) {
            uint8_t pta = 0;
            if (st25r_read_reg(0x21, pta) && ((pta & 0x0Fu) > 0x09u)) {
                sniff_wakeup_ = true;
                return sniff_listener_enter_ready();
            }
        }
        return true;
    }
};

} // namespace nfc_app
