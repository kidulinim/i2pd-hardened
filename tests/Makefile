SYS := $(shell $(CXX) -dumpmachine)

CXXFLAGS += -Wall -Wno-unused-parameter -Wextra -pedantic -O0 -g -std=c++20 -D_GLIBCXX_USE_NANOSLEEP=1 -DOPENSSL_SUPPRESS_DEPRECATED -pthread -Wl,--unresolved-symbols=ignore-in-object-files
INCFLAGS += -I../libi2pd

LIBI2PD = ../libi2pd.a
LIBI2PDCLIENT = ../libi2pdclient.a
LIBI2PDLANG = ../libi2pdlang.a
# i2pd-hardened: the client library and those it refers back to. Every symbol has to be there: with one
# left out (see CXXFLAGS) Debian 13 links a program that does not start, "unexpected PLT reloc type 0x00"
LINKCLIENT = -Wl,--unresolved-symbols=report-all -Wl,--start-group $(LIBI2PDCLIENT) $(LIBI2PD) $(LIBI2PDLANG) -Wl,--end-group

TESTS = \
	test-http-merge_chunked test-http-req test-http-res test-http-url test-http-url_decode \
	test-gost test-gost-sig test-base-64 test-aeadchacha20poly1305 test-blinding \
	test-elligator test-eddsa test-aes test-ratchet-static-key test-leaseset-verify test-log-stop \
	test-new-session-replay test-ratchet-sync \
	test-ratchet-reply-keys \
	test-ratchet-order \
	test-ratchet-talk \
	test-leaseset-request \
	test-queue-wait \
	test-tunnel-build-path \
	test-leaseset-publish \
	test-router-info-age \
	test-i2cp-session-id \
	test-i2cp-stop \
	test-bob-stop

ifneq (, $(findstring mingw, $(SYS))$(findstring windows-gnu, $(SYS))$(findstring cygwin, $(SYS)))
	CXXFLAGS += -DWIN32_LEAN_AND_MEAN
	LDFLAGS += -mwindows -static
	BOOST_SUFFIX = -mt
	NEEDED_LDLIBS = -lwsock32 -lws2_32 -lgdi32 -liphlpapi -lole32
endif

LDLIBS = \
	-lboost_system$(BOOST_SUFFIX) \
	-lboost_program_options$(BOOST_SUFFIX) \
	-lssl \
	-lcrypto \
	-lz \
	$(NEEDED_LDLIBS) \
	-lpthread


all: $(TESTS) run

$(LIBI2PD):
	@echo "Building libi2pd.a ..." && cd .. && $(MAKE) libi2pd.a

# i2pd-hardened: without the torrents client, as the package (its libraries are not linked here)
$(LIBI2PDCLIENT):
	@echo "Building libi2pdclient.a ..." && cd .. && $(MAKE) libi2pdclient.a TORRENTS=no

$(LIBI2PDLANG):
	@echo "Building libi2pdlang.a ..." && cd .. && $(MAKE) libi2pdlang.a

test-http-%: test-http-%.cpp $(LIBI2PD)
	$(CXX) $(CXXFLAGS) $(NEEDED_CXXFLAGS) $(INCFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

test-base-%: test-base-%.cpp $(LIBI2PD)
	$(CXX) $(CXXFLAGS) $(NEEDED_CXXFLAGS) $(INCFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

test-gost: test-gost.cpp $(LIBI2PD)
	$(CXX) $(CXXFLAGS) $(NEEDED_CXXFLAGS) $(INCFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

test-gost-sig: test-gost-sig.cpp $(LIBI2PD)
	$(CXX) $(CXXFLAGS) $(NEEDED_CXXFLAGS) $(INCFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

test-aeadchacha20poly1305: test-aeadchacha20poly1305.cpp $(LIBI2PD)
	 $(CXX) $(CXXFLAGS) $(NEEDED_CXXFLAGS) $(INCFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

test-blinding: test-blinding.cpp $(LIBI2PD)
	 $(CXX) $(CXXFLAGS) $(NEEDED_CXXFLAGS) $(INCFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

test-elligator: test-elligator.cpp $(LIBI2PD)
	 $(CXX) $(CXXFLAGS) $(NEEDED_CXXFLAGS) $(INCFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

test-eddsa: test-eddsa.cpp $(LIBI2PD)
	$(CXX) $(CXXFLAGS) $(NEEDED_CXXFLAGS) $(INCFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

test-aes: test-aes.cpp $(LIBI2PD)
	$(CXX) $(CXXFLAGS) $(NEEDED_CXXFLAGS) $(INCFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

# i2pd-hardened (from INIM patch 0013): a remote LeaseSet's static key is read only
# for X25519-based types (Datagram, Streaming, Destination)
test-ratchet-static-key: test-ratchet-static-key.cpp $(LIBI2PD)
	$(CXX) $(CXXFLAGS) $(NEEDED_CXXFLAGS) $(INCFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

# i2pd-hardened (from INIM patch 0011): LeaseSet2::VerifySignature does not touch buf[-1]
test-leaseset-verify: test-leaseset-verify.cpp $(LIBI2PD)
	$(CXX) $(CXXFLAGS) $(NEEDED_CXXFLAGS) $(INCFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

# i2pd-hardened (from INIM patches 0014, 0018): Log::Stop () returns and loses no line
test-log-stop: test-log-stop.cpp $(LIBI2PD)
	$(CXX) $(CXXFLAGS) $(NEEDED_CXXFLAGS) $(INCFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

# i2pd-hardened (from INIM patch 0023): an ECIES-X25519 New Session is taken once and only
# if it is recent
test-new-session-replay: test-new-session-replay.cpp $(LIBI2PD)
	$(CXX) $(CXXFLAGS) $(NEEDED_CXXFLAGS) $(INCFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

# i2pd-hardened (from INIM patch 0024): both sides of an ECIES-X25519 session agree on it
test-ratchet-sync: test-ratchet-sync.cpp $(LIBI2PD)
	$(CXX) $(CXXFLAGS) $(NEEDED_CXXFLAGS) $(INCFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

test-ratchet-reply-keys: test-ratchet-reply-keys.cpp ratchet-peers.h $(LIBI2PD)
	$(CXX) $(CXXFLAGS) $(NEEDED_CXXFLAGS) $(INCFLAGS) $(LDFLAGS) -o $@ $(filter-out %.h,$^) $(LDLIBS)

test-ratchet-order: test-ratchet-order.cpp ratchet-peers.h $(LIBI2PD)
	$(CXX) $(CXXFLAGS) $(NEEDED_CXXFLAGS) $(INCFLAGS) $(LDFLAGS) -o $@ $(filter-out %.h,$^) $(LDLIBS)

test-ratchet-talk: test-ratchet-talk.cpp ratchet-peers.h $(LIBI2PD)
	$(CXX) $(CXXFLAGS) $(NEEDED_CXXFLAGS) $(INCFLAGS) $(LDFLAGS) -o $@ $(filter-out %.h,$^) $(LDLIBS)

test-leaseset-request: test-leaseset-request.cpp $(LIBI2PD)
	$(CXX) $(CXXFLAGS) $(NEEDED_CXXFLAGS) $(INCFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

test-queue-wait: test-queue-wait.cpp $(LIBI2PD)
	$(CXX) $(CXXFLAGS) $(NEEDED_CXXFLAGS) $(INCFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

test-tunnel-build-path: test-tunnel-build-path.cpp $(LIBI2PD)
	$(CXX) $(CXXFLAGS) $(NEEDED_CXXFLAGS) $(INCFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

test-leaseset-publish: test-leaseset-publish.cpp $(LIBI2PD)
	$(CXX) $(CXXFLAGS) $(NEEDED_CXXFLAGS) $(INCFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

test-router-info-age: test-router-info-age.cpp $(LIBI2PD)
	$(CXX) $(CXXFLAGS) $(NEEDED_CXXFLAGS) $(INCFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

test-i2cp-session-id: test-i2cp-session-id.cpp test-sock.h $(LIBI2PDCLIENT) $(LIBI2PD) $(LIBI2PDLANG)
	$(CXX) $(CXXFLAGS) $(NEEDED_CXXFLAGS) $(INCFLAGS) -I../libi2pd_client $(LDFLAGS) -o $@ $< $(LINKCLIENT) $(LDLIBS)

test-i2cp-stop: test-i2cp-stop.cpp test-sock.h $(LIBI2PDCLIENT) $(LIBI2PD) $(LIBI2PDLANG)
	$(CXX) $(CXXFLAGS) $(NEEDED_CXXFLAGS) $(INCFLAGS) -I../libi2pd_client $(LDFLAGS) -o $@ $< $(LINKCLIENT) $(LDLIBS)

test-bob-stop: test-bob-stop.cpp test-sock.h $(LIBI2PDCLIENT) $(LIBI2PD) $(LIBI2PDLANG)
	$(CXX) $(CXXFLAGS) $(NEEDED_CXXFLAGS) $(INCFLAGS) -I../libi2pd_client $(LDFLAGS) -o $@ $< $(LINKCLIENT) $(LDLIBS)

run: $(TESTS)
	@for TEST in $(TESTS); do echo Running $$TEST; ./$$TEST ; done

clean:
	rm -f $(TESTS)
