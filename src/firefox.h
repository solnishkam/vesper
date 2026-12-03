#pragma once
#include "browsers.h"

namespace vsp::firefox {

struct Profile {
    std::wstring dir;
    std::wstring label;
};

// Every Firefox-family install on the box, present or not.
struct Family {
    std::wstring name;
    std::wstring install_dir;   // holds nss3.dll
    std::wstring profile_root;  // holds Profiles\*
};

std::vector<Family> families();
std::vector<Profile> profiles(const Family& f);

// NSS-backed login decryption plus plaintext cookie harvesting.
void harvest(const Family& f, browsers::Sink& sink);

} // namespace vsp::firefox