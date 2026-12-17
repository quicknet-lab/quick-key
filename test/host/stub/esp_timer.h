#pragma once
// Host stand-in for the ESP-IDF timer: time moves only when a test moves it.
#include <stdint.h>

__attribute__((weak)) int64_t g_fake_time_us;

static inline int64_t esp_timer_get_time(void) { return g_fake_time_us; }
