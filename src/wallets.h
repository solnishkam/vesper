#pragma once
#include "browsers.h"

namespace vsp::wallets {

struct Extension {
    const wchar_t* id;
    const wchar_t* name;
};

const std::vector<Extension>& extensions();

// Extension storage across every Chromium profile, plus desktop wallet stores.
void harvest(browsers::Sink& sink, const std::wstring& temp_root);

} // namespace vsp::wallets