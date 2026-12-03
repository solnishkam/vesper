#pragma once
#include "browsers.h"

namespace vsp::apps {

void harvest(browsers::Sink& sink, const std::wstring& temp_root);

void discord(browsers::Sink& sink);
void steam(browsers::Sink& sink);
void telegram(browsers::Sink& sink);
void ftp_clients(browsers::Sink& sink);
void vpn(browsers::Sink& sink);
void keys(browsers::Sink& sink);
void credentials(browsers::Sink& sink);
void wifi(browsers::Sink& sink, const std::wstring& temp_root);

} // namespace vsp::apps