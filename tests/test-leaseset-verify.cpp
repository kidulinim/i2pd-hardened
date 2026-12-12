// i2pd-hardened (from INIM patch 0011): LeaseSet2::VerifySignature must not touch the
// byte before the LeaseSet buffer. Upstream wrote the store type into buf[-1] and
// restored it, assuming buf sits inside a DatabaseStore message; on the I2CP path buf
// is the start of a heap allocation. Here the LeaseSet starts on a page whose
// predecessor is PROT_NONE: any access to buf[-1] is a SIGSEGV, deterministically.
#include <cassert>
#include <cstring>
#include <iostream>
#include <vector>
#include <sys/mman.h>
#include <unistd.h>
#include <openssl/rand.h>
#include "Crypto.h"
#include "Identity.h"
#include "LeaseSet.h"
#include "Timestamp.h"

using namespace i2p::data;

static int g_Checks = 0;
#define CHECK(x) do { assert (x); g_Checks++; } while (0)

// standard LS2 body (without the store type byte), one X25519 key, one lease, signed
static std::vector<uint8_t> BuildLS2 (const PrivateKeys& keys)
{
	uint32_t published = i2p::util::GetSecondsSinceEpoch ();
	auto identity = keys.GetPublic ();
	std::vector<uint8_t> b (identity->GetFullLen ());
	identity->ToBuffer (b.data (), b.size ());
	auto put16 = [&b](uint16_t v) { b.push_back (v >> 8); b.push_back (v); };
	auto put32 = [&](uint32_t v) { put16 (v >> 16); put16 (v); };
	put32 (published); put16 (600); put16 (0); put16 (0); // expires, flags, properties
	uint8_t priv[32], pub[32];
	PrivateKeys::GenerateCryptoKeyPair (CRYPTO_KEY_TYPE_ECIES_X25519_AEAD, priv, pub);
	b.push_back (1); put16 (CRYPTO_KEY_TYPE_ECIES_X25519_AEAD); put16 (32);
	b.insert (b.end (), pub, pub + 32);
	b.push_back (1);
	uint8_t gw[32]; RAND_bytes (gw, 32);
	b.insert (b.end (), gw, gw + 32); put32 (1000); put32 (published + 600);
	std::vector<uint8_t> sb (1, NETDB_STORE_TYPE_STANDARD_LEASESET2);
	sb.insert (sb.end (), b.begin (), b.end ());
	std::vector<uint8_t> sig (keys.GetSignatureLen ());
	keys.Sign (sb.data (), sb.size (), sig.data ());
	b.insert (b.end (), sig.begin (), sig.end ());
	return b;
}

int main ()
{
	auto keys = PrivateKeys::CreateRandomKeys (SIGNING_KEY_TYPE_EDDSA_SHA512_ED25519, CRYPTO_KEY_TYPE_ECIES_X25519_AEAD);
	auto ls2 = BuildLS2 (keys);
	long page = sysconf (_SC_PAGESIZE);
	assert ((long)ls2.size () < page);

	// two pages: a guard page without access, then the LeaseSet at the very start of the second
	uint8_t * mem = (uint8_t *)mmap (nullptr, 2 * page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	assert (mem != MAP_FAILED);
	assert (mprotect (mem, page, PROT_NONE) == 0);
	uint8_t * buf = mem + page;
	memcpy (buf, ls2.data (), ls2.size ());

	LeaseSet2 ls (NETDB_STORE_TYPE_STANDARD_LEASESET2, buf, ls2.size ());
	CHECK (ls.IsValid ());
	CHECK (ls.GetIdentHash () == keys.GetPublic ()->GetIdentHash ());
	CHECK (!memcmp (buf, ls2.data (), ls2.size ())); // the buffer is unchanged
	std::cout << "V1 a signed LeaseSet2 at the start of a page after a PROT_NONE page: verified, buffer untouched" << std::endl;

	// a broken signature is still refused
	buf[ls2.size () - 1] ^= 0xFF;
	LeaseSet2 bad (NETDB_STORE_TYPE_STANDARD_LEASESET2, buf, ls2.size ());
	CHECK (!bad.IsValid ());
	std::cout << "V2 the same LeaseSet2 with one signature byte flipped: refused" << std::endl;

	munmap (mem, 2 * page);
	std::cout << "test-leaseset-verify: all checks passed (" << g_Checks << " checks)" << std::endl;
	return 0;
}
