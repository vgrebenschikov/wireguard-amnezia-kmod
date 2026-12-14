PACKAGE=	tests

ATF_TESTS_SH+=	if_wg
ATF_TESTS_SH+=	if_awg
ATF_TESTS_SH+=	if_awgcfg
ATF_TESTS_SH+=	if_awg_padding
ATF_TESTS_SH+=	if_awg1
ATF_TESTS_SH+=	if_awg2
ATF_TESTS_SH+=	if_awg3
ATF_TESTS_SH+=	awg_quic

# The netmap bridge application is used by if_wg tests.
.PATH:	/usr/src/tools/tools/netmap
PROGS+=		bridge
LIBADD.bridge+=	netmap

# The tests are written to be run in parallel, but doing so leads to random
# panics.  I think it's because the kernel's list of interfaces isn't properly
# locked.
TEST_METADATA+=	is_exclusive=true


MAN=

CFLAGS+=        -I${.CURDIR:H:H}

.include <bsd.test.mk>

# Default driver is if_wg(4). Override for the port-renamed module, e.g.:
#   WG_KMOD=if_amn make test
test: all
	kyua test
