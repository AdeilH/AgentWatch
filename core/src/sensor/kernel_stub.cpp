// Non-kernel builds: the sensor explains itself and exits 2 (spec §12.6).
#include "sensor.hpp"

namespace aw::sensor {

int run_kernel(const Options &, const dsl::RuleSet &) { return -1; } // sentinel: caller prints

} // namespace aw::sensor
