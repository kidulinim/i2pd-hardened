// i2pd-hardened: messages of a session may overtake each other. Before, the first message of
// every set of session tags could not be read if a later one had come before it: the key for it
// was made on the way to the later one's and thrown away.
//  O1 the first messages after the handshake in any order, both directions
//  O2 the same after the next key exchange (new sets of tags)
#include <algorithm>
#include <random>
#include "ratchet-peers.h"

static const int NUM_MESSAGES = 8;

// from sends some messages, they arrive in the given order
static void Shuffled (std::shared_ptr<Peer> from, std::shared_ptr<Peer> to, const std::vector<int>& order)
{
	std::vector<Msg> msgs;
	for (int i = 0; i < NUM_MESSAGES; i++) msgs.push_back (from->Send (*to, "message " + std::to_string (i)));
	for (auto it: order)
		CHECK (to->Receive (msgs[it]) && to->received.back () == "message " + std::to_string (it));
}

static void Test (boost::asio::io_context& service, i2p::data::CryptoKeyType type)
{
	std::cout << "Key type " << type << std::endl;
	std::mt19937 rng (type);
	std::vector<int> order (NUM_MESSAGES);
	for (int i = 0; i < NUM_MESSAGES; i++) order[i] = NUM_MESSAGES - 1 - i;
	for (int i = 0; i < 50; i++) // backwards first
	{
		auto alice = Peer::Create (service, type), bob = Peer::Create (service, type);
		CHECK (bob->ReceiveNewSession (alice->Send (*bob, "request")) && alice->Receive (bob->Send (*alice, "reply")));
		Shuffled (alice, bob, order);
		Shuffled (bob, alice, order);
		std::shuffle (order.begin (), order.end (), rng);
	}
	std::cout << "O1 the first messages in any order" << std::endl;
	if (type != i2p::data::CRYPTO_KEY_TYPE_ECIES_X25519_AEAD) return; // not different later on
	for (int first = 0; first < NUM_MESSAGES; first++) // the new set of tags starts at another place among them
	{
		auto alice = Peer::Create (service, type), bob = Peer::Create (service, type);
		CHECK (bob->ReceiveNewSession (alice->Send (*bob, "request")) && alice->Receive (bob->Send (*alice, "reply")));
		for (int i = 0; i < i2p::garlic::ECIESX25519_TAGSET_MAX_NUM_TAGS - 4*NUM_MESSAGES + first; i++)
		{
			CHECK (bob->Receive (alice->Send (*bob, "to Bob")));
			if (!(i % 100)) CHECK (alice->Receive (bob->Send (*alice, "to Alice")));
		}
		for (int i = 0; i < NUM_MESSAGES; i++)
		{
			std::shuffle (order.begin (), order.end (), rng);
			Shuffled (alice, bob, order);
			Shuffled (bob, alice, order);
		}
	}
	std::cout << "O2 the same after the next key exchange" << std::endl;
}

int main ()
{
	i2p::crypto::InitCrypto (false);
	boost::asio::io_context service;
	for (auto type: KeyTypes ())
		Test (service, type);
	std::cout << "test-ratchet-order: all checks passed" << std::endl;
	return 0;
}
