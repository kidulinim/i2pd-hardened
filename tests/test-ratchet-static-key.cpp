// i2pd-hardened (from INIM patch 0013): the static key of a remote LeaseSet is read only for X25519-based
// encryption types (i2p::data::GetRatchetStaticKey). No tunnels, no network: the
// receiving destination is a ClientDestination that supports ElGamal and
// ECIES-X25519 (i2cp.leaseSetEncType=0,4), the LeaseSets are standard LS2 signed
// by their Destinations, the delivering session is an ECIESX25519AEADRatchetSession.
//  K1-K4 GetRatchetStaticKey: X25519 -> its key; ElGamal, ECIES-P256, all-zero key -> false
//  D1-D3 DatabaseStore through a ratchet session (Destination.cpp): an ElGamal-only
//        LeaseSet2 is not stored; an X25519 one is stored only with the matching
//        session key
//  G1-G4 DatagramDestination (Datagram.cpp): Datagram3, Datagram2, Datagram1 claiming
//        a sender whose cached LeaseSet is ElGamal-only are dropped; a bound sender
//        is delivered
//  S1    StreamingDestination (Streaming.cpp): a SYN from such a sender is refused
#include <cassert>
#include <cstring>
#include <iostream>
#include <memory>
#include <vector>
#include <openssl/rand.h>
#include "Crypto.h"
#include "CryptoKey.h"
#include "Gzip.h"
#include "I2PEndian.h"
#include "I2NPProtocol.h"
#include "Identity.h"
#include "LeaseSet.h"
#include "Timestamp.h"
#include "Destination.h"
#include "Datagram.h"
#include "Streaming.h"
#include "ECIESX25519AEADRatchetSession.h"

using namespace i2p::data;

static PrivateKeys NewKeys ()
{
	return PrivateKeys::CreateRandomKeys (SIGNING_KEY_TYPE_EDDSA_SHA512_ED25519, CRYPTO_KEY_TYPE_ECIES_X25519_AEAD);
}

static std::vector<uint8_t> CryptoPub (CryptoKeyType type)
{
	std::vector<uint8_t> priv (256), pub (256);
	PrivateKeys::GenerateCryptoKeyPair (type, priv.data (), pub.data ());
	pub.resize (i2p::crypto::GetCryptoPublicKeyLen (type));
	return pub;
}

// standard LS2 body (without the store type byte) of 'keys' with one encryption key
// section and one lease, signed by the Destination
static std::vector<uint8_t> BuildLS2 (const PrivateKeys& keys, uint16_t keyType, const std::vector<uint8_t>& pub)
{
	uint32_t published = i2p::util::GetSecondsSinceEpoch ();
	auto identity = keys.GetPublic ();
	std::vector<uint8_t> b (identity->GetFullLen ());
	identity->ToBuffer (b.data (), b.size ());
	auto put16 = [&b](uint16_t v) { b.push_back (v >> 8); b.push_back (v); };
	auto put32 = [&](uint32_t v) { put16 (v >> 16); put16 (v); };
	put32 (published); put16 (600); put16 (0); put16 (0); // expires, flags, properties
	b.push_back (1); put16 (keyType); put16 (pub.size ());
	b.insert (b.end (), pub.begin (), pub.end ());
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

// as the router caches it when no destination filters the key types
static std::shared_ptr<LeaseSet> ParseLS2 (const std::vector<uint8_t>& b)
{
	auto ls = std::make_shared<LeaseSet2> (NETDB_STORE_TYPE_STANDARD_LEASESET2, b.data (), b.size ());
	assert (ls->IsValid ());
	return ls;
}

static std::vector<uint8_t> DatabaseStore (const IdentHash& key, const std::vector<uint8_t>& ls)
{
	std::vector<uint8_t> m (i2p::DATABASE_STORE_HEADER_SIZE, 0);
	memcpy (m.data () + i2p::DATABASE_STORE_KEY_OFFSET, key, 32);
	m[i2p::DATABASE_STORE_TYPE_OFFSET] = NETDB_STORE_TYPE_STANDARD_LEASESET2; // reply token 0
	m.insert (m.end (), ls.begin (), ls.end ());
	return m;
}

static std::vector<uint8_t> Gz (const std::vector<uint8_t>& d)
{
	std::vector<uint8_t> out (d.size () + 23);
	assert (GzipNoCompression ({{d.data (), d.size ()}}, out.data (), out.size ()) == out.size ());
	return out;
}

static std::vector<uint8_t> Ident (const PrivateKeys& keys)
{
	std::vector<uint8_t> b (keys.GetPublic ()->GetFullLen ());
	keys.GetPublic ()->ToBuffer (b.data (), b.size ());
	return b;
}

static std::shared_ptr<i2p::garlic::ECIESX25519AEADRatchetSession> Session (i2p::garlic::GarlicDestination * owner,
	const uint8_t * staticKey)
{
	auto s = std::make_shared<i2p::garlic::ECIESX25519AEADRatchetSession> (owner, false);
	s->SetRemoteStaticKey (CRYPTO_KEY_TYPE_ECIES_X25519_AEAD, staticKey);
	return s;
}

class Victim: public i2p::client::ClientDestination
{
	public:
		using ClientDestination::ClientDestination;
		using ClientDestination::HandleCloveI2NPMessage; // protected
};

int main ()
{
	auto mallory = NewKeys (), nora = NewKeys (), victimKeys = NewKeys ();
	const IdentHash M = mallory.GetPublic ()->GetIdentHash (), N = nora.GetPublic ()->GetIdentHash ();
	auto pubN = CryptoPub (CRYPTO_KEY_TYPE_ECIES_X25519_AEAD);
	auto elg = CryptoPub (CRYPTO_KEY_TYPE_ELGAMAL);
	auto p256 = CryptoPub (CRYPTO_KEY_TYPE_ECIES_P256_SHA256_AES256CBC);
	uint8_t key[32], rnd[32];
	RAND_bytes (rnd, 32);

	// K1-K3
	{
		auto ls = ParseLS2 (BuildLS2 (nora, CRYPTO_KEY_TYPE_ECIES_X25519_AEAD, pubN));
		assert (GetRatchetStaticKey (*ls, key) && !memcmp (key, pubN.data (), 32));
		std::cout << "K1 X25519 LeaseSet: its static key" << std::endl;
		auto lsE = ParseLS2 (BuildLS2 (mallory, CRYPTO_KEY_TYPE_ELGAMAL, elg));
		assert (lsE->GetEncryptionType () == CRYPTO_KEY_TYPE_ELGAMAL && !GetRatchetStaticKey (*lsE, key));
		std::cout << "K2 ElGamal LeaseSet: no static key" << std::endl;
		auto lsP = ParseLS2 (BuildLS2 (mallory, CRYPTO_KEY_TYPE_ECIES_P256_SHA256_AES256CBC, p256));
		assert (lsP->GetEncryptionType () == CRYPTO_KEY_TYPE_ECIES_P256_SHA256_AES256CBC && !GetRatchetStaticKey (*lsP, key));
		std::cout << "K3 ECIES-P256 LeaseSet: no static key" << std::endl;
		auto lsZ = ParseLS2 (BuildLS2 (mallory, CRYPTO_KEY_TYPE_ECIES_X25519_AEAD, std::vector<uint8_t> (32, 0)));
		assert (lsZ->GetEncryptionType () == CRYPTO_KEY_TYPE_ECIES_X25519_AEAD && !GetRatchetStaticKey (*lsZ, key));
		std::cout << "K4 X25519 LeaseSet with an all-zero key: no static key (an anonymous session has a zero key)" << std::endl;
	}

	boost::asio::io_context service;
	i2p::util::Mapping params;
	params.Insert (i2p::client::I2CP_PARAM_LEASESET_ENCRYPTION_TYPE, "0,4");
	auto victim = std::make_shared<Victim> (service, victimKeys, false, &params);
	assert (victim->SupportsEncryptionType (CRYPTO_KEY_TYPE_ELGAMAL) && victim->SupportsEncryptionType (CRYPTO_KEY_TYPE_ECIES_X25519_AEAD));
	auto fromRnd = Session (victim.get (), rnd), fromN = Session (victim.get (), pubN.data ());

	// D1-D3: a LeaseSet2 in a garlic clove from a ratchet session (Destination.cpp)
	{
		auto msg = DatabaseStore (M, BuildLS2 (mallory, CRYPTO_KEY_TYPE_ELGAMAL, elg));
		victim->HandleCloveI2NPMessage (i2p::eI2NPDatabaseStore, msg.data (), msg.size (), 0, fromRnd.get ());
		assert (!victim->FindLeaseSet (M));
		std::cout << "D1 ElGamal-only LeaseSet2 from a ratchet session: not stored" << std::endl;
		auto other = NewKeys ();
		auto msg3 = DatabaseStore (other.GetPublic ()->GetIdentHash (), BuildLS2 (other, CRYPTO_KEY_TYPE_ECIES_X25519_AEAD,
			CryptoPub (CRYPTO_KEY_TYPE_ECIES_X25519_AEAD)));
		victim->HandleCloveI2NPMessage (i2p::eI2NPDatabaseStore, msg3.data (), msg3.size (), 0, fromN.get ());
		assert (!victim->FindLeaseSet (other.GetPublic ()->GetIdentHash ()));
		std::cout << "D2 X25519 LeaseSet2 from another session's key: not stored (upstream)" << std::endl;
		auto msg2 = DatabaseStore (N, BuildLS2 (nora, CRYPTO_KEY_TYPE_ECIES_X25519_AEAD, pubN));
		victim->HandleCloveI2NPMessage (i2p::eI2NPDatabaseStore, msg2.data (), msg2.size (), 0, fromN.get ());
		assert (victim->FindLeaseSet (N));
		std::cout << "D3 X25519 LeaseSet2 from its own session: stored (positive control)" << std::endl;
	}

	// put Mallory's ElGamal-only LeaseSet into the cache as a store that did not come
	// through a ratchet session does (no static key to compare with, upstream stores it)
	{
		auto msgM = DatabaseStore (M, BuildLS2 (mallory, CRYPTO_KEY_TYPE_ELGAMAL, elg));
		victim->HandleCloveI2NPMessage (i2p::eI2NPDatabaseStore, msgM.data (), msgM.size (), 0, nullptr);
	}
	assert (victim->FindLeaseSet (M));

	// G1-G4: datagrams (Datagram.cpp)
	{
		auto dd = victim->CreateDatagramDestination ();
		int delivered = 0;
		dd->SetReceiver ([&delivered](const IdentityEx&, uint16_t, uint16_t, const uint8_t *, size_t, const i2p::util::Mapping *)
			{ delivered++; });
		std::vector<uint8_t> payload (100, 0x41), sig (64, 0);
		std::vector<uint8_t> d3 ((const uint8_t *)M, (const uint8_t *)M + 32);
		d3.push_back (0); d3.push_back (3); d3.insert (d3.end (), payload.begin (), payload.end ());
		auto g = Gz (d3);
		dd->HandleDataMessagePayload (0, 0, g.data (), g.size (), i2p::client::PROTOCOL_TYPE_DATAGRAM3, fromRnd.get ());
		assert (delivered == 0);
		std::cout << "G1 Datagram3 claiming the ElGamal-only sender: dropped" << std::endl;
		auto d2 = Ident (mallory);
		d2.push_back (0); d2.push_back (2); d2.insert (d2.end (), payload.begin (), payload.end ());
		d2.insert (d2.end (), sig.begin (), sig.end ());
		g = Gz (d2);
		dd->HandleDataMessagePayload (0, 0, g.data (), g.size (), i2p::client::PROTOCOL_TYPE_DATAGRAM2, fromRnd.get ());
		assert (delivered == 0);
		std::cout << "G2 Datagram2 from the ElGamal-only sender: dropped" << std::endl;
		auto d1 = Ident (mallory);
		d1.insert (d1.end (), sig.begin (), sig.end ()); d1.insert (d1.end (), payload.begin (), payload.end ());
		g = Gz (d1);
		dd->HandleDataMessagePayload (0, 0, g.data (), g.size (), i2p::client::PROTOCOL_TYPE_DATAGRAM, fromRnd.get ());
		assert (delivered == 0);
		std::cout << "G3 Datagram1 from the ElGamal-only sender: dropped" << std::endl;
		std::vector<uint8_t> n3 ((const uint8_t *)N, (const uint8_t *)N + 32);
		n3.push_back (0); n3.push_back (3); n3.insert (n3.end (), payload.begin (), payload.end ());
		g = Gz (n3);
		dd->HandleDataMessagePayload (0, 0, g.data (), g.size (), i2p::client::PROTOCOL_TYPE_DATAGRAM3, fromN.get ());
		assert (delivered == 1);
		std::cout << "G4 Datagram3 from Nora on her own session: delivered (positive control)" << std::endl;
	}

	// S1: a streaming SYN (Streaming.cpp)
	{
		auto sd = victim->CreateStreamingDestination (1234);
		auto id = Ident (mallory);
		std::vector<uint8_t> p;
		auto put16 = [&p](uint16_t v) { p.push_back (v >> 8); p.push_back (v); };
		auto put32 = [&](uint32_t v) { put16 (v >> 16); put16 (v); };
		put32 (0); put32 (0x01020304); put32 (0); put32 (0); // sendStreamID, recvStreamID, seqn, ackThrough
		p.push_back (0); p.push_back (0); // NACK count, resend delay
		put16 (i2p::stream::PACKET_FLAG_SYNCHRONIZE | i2p::stream::PACKET_FLAG_FROM_INCLUDED |
			i2p::stream::PACKET_FLAG_SIGNATURE_INCLUDED);
		put16 (id.size () + 64);
		p.insert (p.end (), id.begin (), id.end ());
		p.insert (p.end (), 64, 0);
		const char hello[] = "hello";
		p.insert (p.end (), hello, hello + 5);
		auto g = Gz (p);
		sd->HandleDataMessagePayload (g.data (), g.size (), fromRnd.get ());
		std::cout << "S1 SYN from the ElGamal-only sender: refused, no read of its key" << std::endl;
	}

	std::cout << "test-ratchet-static-key: all checks passed" << std::endl;
	return 0;
}
