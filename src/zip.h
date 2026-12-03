#pragma once
#include "common.h"

namespace vsp::zip {

// Packs every file under root into a stored (method 0) archive at out_path.
// Stops adding once max_total bytes of payload have been written.
bool pack(const std::wstring& root, const std::wstring& out_path, size_t max_total);

// Payload bytes actually written, valid after a successful pack.
size_t last_size();

} // namespace vsp::zip