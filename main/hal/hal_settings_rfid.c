#include "hal_settings.h"

#include <time.h>
#include <string.h>
#include <strings.h>
#include <stdio.h>
#include <stdlib.h>
#include <dirent.h>
#include <unistd.h>

// ---------------------------------------------------------------------------
// Time
// ---------------------------------------------------------------------------
void hal_time_str(char *buf, int buf_size)
{
    time_t t = time(NULL);
    struct tm *tm_info = localtime(&t);
    if (tm_info) {
        strftime(buf, buf_size, "%H:%M", tm_info);
    } else {
        snprintf(buf, buf_size, "--:--");
    }
}

// ---------------------------------------------------------------------------
// small sysfs helpers
// ---------------------------------------------------------------------------
static int read_long_file(const char *path, long *out)
{
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    long v = 0;
    int ok = (fscanf(f, "%ld", &v) == 1);
    fclose(f);
    if (ok && out) *out = v;
    return ok;
}

static int read_str_file(const char *path, char *buf, size_t len)
{
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    if (!fgets(buf, (int)len, f)) { fclose(f); return 0; }
    fclose(f);
    size_t n = strlen(buf);
    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r')) buf[--n] = 0;
    return 1;
}

static int path_exists(const char *dir, const char *name)
{
    char p[320];
    snprintf(p, sizeof(p), "%s/%s", dir, name);
    return access(p, R_OK) == 0;
}

// ---------------------------------------------------------------------------
// Battery
//
// The CardputerZero exposes a BQ27220 fuel gauge as a standard Linux
// power_supply. Its sysfs node name is not fixed (e.g. "bq27220-0", "bat",
// ...), so — like the official launcher — scan /sys/class/power_supply and
// pick the first node of type "Battery" that has a capacity file, preferring
// a bq27* node. The previous hard-coded BAT0/battery paths do not exist on
// this device, which is why the percentage stayed frozen.
// ---------------------------------------------------------------------------
hal_battery_info_t hal_battery_read(void)
{
    hal_battery_info_t info = {0};

    const char *base = "/sys/class/power_supply";
    DIR *dp = opendir(base);
    if (!dp) return info;

    char chosen[288] = {0};
    char fallback[288] = {0};
    struct dirent *ent;
    while ((ent = readdir(dp)) != NULL) {
        if (ent->d_name[0] == '.') continue;
        char dir[288];
        snprintf(dir, sizeof(dir), "%s/%s", base, ent->d_name);

        if (!path_exists(dir, "capacity")) continue;

        char type[64] = {0};
        char type_path[320];
        snprintf(type_path, sizeof(type_path), "%s/type", dir);
        int is_batt = (read_str_file(type_path, type, sizeof(type)) &&
                       strcasecmp(type, "Battery") == 0);

        if (is_batt && (strstr(ent->d_name, "bq27") != NULL)) {
            snprintf(chosen, sizeof(chosen), "%s", dir);
            break;  // best match
        }
        if (is_batt && chosen[0] == 0) snprintf(chosen, sizeof(chosen), "%s", dir);
        if (fallback[0] == 0) snprintf(fallback, sizeof(fallback), "%s", dir);
    }
    closedir(dp);

    const char *dir = chosen[0] ? chosen : (fallback[0] ? fallback : NULL);
    if (!dir) return info;

    char path[320];
    long v = 0;

    snprintf(path, sizeof(path), "%s/capacity", dir);
    if (read_long_file(path, &v)) {
        info.soc   = (int)v;
        info.valid = 1;
    } else {
        return info;  // no SOC → nothing useful
    }

    snprintf(path, sizeof(path), "%s/voltage_now", dir);
    if (read_long_file(path, &v)) info.voltage_mv = (int)(v / 1000);   // µV → mV

    snprintf(path, sizeof(path), "%s/current_now", dir);
    if (read_long_file(path, &v) || (snprintf(path, sizeof(path), "%s/current_instant", dir),
                                     read_long_file(path, &v)))
        info.current_ma = (int)(v / 1000);                             // µA → mA

    snprintf(path, sizeof(path), "%s/temp", dir);
    if (read_long_file(path, &v)) info.temperature_c10 = (int)v;       // 0.1 °C units

    return info;
}

// ---------------------------------------------------------------------------
// Backlight (stub)
// ---------------------------------------------------------------------------
int hal_backlight_read(void)  { return 100; }
int hal_backlight_max(void)   { return 100; }
int hal_backlight_write(int v){ (void)v; return 0; }

// ---------------------------------------------------------------------------
// Volume (stub)
// ---------------------------------------------------------------------------
int hal_volume_read(void)       { return 0; }
int hal_volume_write(int v)     { (void)v; return 0; }

// ---------------------------------------------------------------------------
// WiFi
//
// The standalone RFID app does not *manage* WiFi (no connect/scan), but it can
// report the live status read straight from the kernel so the top-bar bars are
// correct: find the wireless interface under /sys/class/net, use operstate/
// carrier for "connected", and read the signal level (dBm) from
// /proc/net/wireless. The UI maps the dBm value to a 0..100 quality.
// ---------------------------------------------------------------------------
hal_wifi_status_t hal_wifi_get_status(void)
{
    hal_wifi_status_t ws = {0};

    // 1) Locate a wireless interface (one that has a "wireless" sysfs node).
    char iface[32] = {0};
    DIR *dp = opendir("/sys/class/net");
    if (dp) {
        struct dirent *e;
        while ((e = readdir(dp)) != NULL) {
            if (e->d_name[0] == '.') continue;
            char p[300];
            snprintf(p, sizeof(p), "/sys/class/net/%s/wireless", e->d_name);
            if (access(p, F_OK) == 0) {
                snprintf(iface, sizeof(iface), "%s", e->d_name);
                break;
            }
            snprintf(p, sizeof(p), "/sys/class/net/%s/phy80211", e->d_name);
            if (access(p, F_OK) == 0) {
                snprintf(iface, sizeof(iface), "%s", e->d_name);
                break;
            }
        }
        closedir(dp);
    }
    if (!iface[0]) return ws;  // no WiFi hardware present

    // 2) Connected? operstate == "up" (associated) or carrier == 1.
    char op[32] = {0};
    char pp[320];
    snprintf(pp, sizeof(pp), "/sys/class/net/%s/operstate", iface);
    if (read_str_file(pp, op, sizeof(op)) && strcasecmp(op, "up") == 0) {
        ws.connected = 1;
    } else {
        long carrier = 0;
        snprintf(pp, sizeof(pp), "/sys/class/net/%s/carrier", iface);
        if (read_long_file(pp, &carrier) && carrier == 1) ws.connected = 1;
    }

    // 3) Signal level (dBm) from /proc/net/wireless. Line layout:
    //       wlan0: 0000   70.  -45.  -256 ...
    //    tokens after the colon: status(hex) link(float) level(float,dBm).
    FILE *f = fopen("/proc/net/wireless", "r");
    if (f) {
        char line[256];
        while (fgets(line, sizeof(line), f)) {
            const char *colon = strchr(line, ':');
            if (!colon) continue;
            // Trim leading spaces of the interface name and compare.
            const char *name = line;
            while (*name == ' ' || *name == '\t') ++name;
            size_t nlen = (size_t)(colon - name);
            if (nlen != strlen(iface) || strncmp(name, iface, nlen) != 0) continue;

            unsigned int status = 0;
            float link = 0.f, level = 0.f;
            if (sscanf(colon + 1, "%x %f %f", &status, &link, &level) >= 3) {
                ws.signal = (int)level;  // dBm (negative)
            }
            break;
        }
        fclose(f);
    }

    return ws;
}
int hal_wifi_scan(hal_wifi_ap_t *out, int max_aps) { (void)out; (void)max_aps; return 0; }
int hal_wifi_connect(const char *ssid, const char *password) { (void)ssid; (void)password; return -1; }
int hal_wifi_disconnect(void) { return 0; }

// ---------------------------------------------------------------------------
// Bluetooth (stub)
// ---------------------------------------------------------------------------
hal_bt_status_t hal_bt_get_status(void) { hal_bt_status_t s = {0}; return s; }
int hal_bt_set_power(int on)              { (void)on; return 0; }
int hal_bt_scan(hal_bt_device_t *out, int max_devices) { (void)out; (void)max_devices; return 0; }
