#pragma once
#include "browsers.h"

namespace vsp::sysinfo {

// Host, hardware, security-product and geo profile into SystemInfo.txt.
void report(browsers::Sink& sink, const std::string& analysis_summary);

// Multi-monitor capture to Screen.png.
bool screenshot(browsers::Sink& sink);

} // namespace vsp::sysinfo