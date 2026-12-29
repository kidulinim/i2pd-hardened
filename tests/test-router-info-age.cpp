// i2pd-hardened: what a router gives to its peers after the device has slept.
//  RA1) after 0, 1 and 5 hours without a timer the RouterInfo given to a peer is of now
//       (before: of before the sleep, and peers refuse one older than 54 or 90 minutes);
//  RA2) as long as it is recent it is not signed anew for every peer.
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <string>
#include <unistd.h>
#include "Config.h"
#include "FS.h"
#include "Log.h"
#include "RouterContext.h"
#include "RouterInfo.h"
#include "Timestamp.h"

#define CHECK(x) do { if (!(x)) { std::cerr << __LINE__ << ": " #x << std::endl; _exit (1); } } while (0)

static uint64_t Given () // to a peer; when it was made, in milliseconds
{
	auto buf = i2p::context.CopyRouterInfoBuffer ();
	i2p::data::RouterInfo r (buf->data (), i2p::context.GetRouterInfo ().GetBufferLen ());
	CHECK (!r.IsUnreachable ());
	return r.GetTimestamp ();
}

int main ()
{
	i2p::log::Logger ().SetLogLevel ("none");
	char dir[] = "/tmp/i2pd-ri-age-XXXXXX";
	std::string d = mkdtemp (dir), datadir = "--datadir=" + d;
	const char * argv[] = { "test", datadir.c_str () };
	i2p::config::Init ();
	i2p::config::ParseCmdline (2, (char **)argv);
	i2p::config::Finalize ();
	i2p::fs::DetectDataDir (d, false);
	i2p::fs::Init ();
	i2p::context.Init ();

	for (int hours: { 0, 1, 5 })
	{
		if (hours) i2p::util::AdjustTimeOffset (hours*3600);
		auto made = Given (), now = i2p::util::GetMillisecondsSinceEpoch ();
		CHECK (made <= now && now < made + 60000);
	}
	std::cout << "RA1) of now, also after hours of sleep" << std::endl;

	auto made = Given ();
	i2p::util::AdjustTimeOffset (1800);
	CHECK (Given () == made);
	std::cout << "RA2) the same for half an hour" << std::endl;

	std::filesystem::remove_all (d);
	std::cout << "test-router-info-age: all checks passed" << std::endl;
	return 0;
}
