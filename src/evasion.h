#pragma once
#include "common.h"

namespace vsp::evasion {

struct Finding {
    std::string reason;
    int         weight;
};

struct Report {
    int                  score = 0;
    std::vector<Finding> hits;
    void add(std::string why, int w) { hits.push_back({ std::move(why), w }); score += w; }
    std::string summary() const;
};

// Weighted sandbox / analysis detection. Higher score = more likely real metal.
Report evaluate();

// True when the environment looks hostile.
bool suspicious(const Report& r);

// Blocks until the environment looks real, or until the budget is spent.
// Returns the final report.
Report gate();

// Anti-debug primitives, exposed for the main flow.
bool debugger_attached();
bool hardware_breakpoints();
bool timing_anomaly();

} // namespace vsp::evasion