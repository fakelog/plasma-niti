CXX ?= g++
OUT ?= build
MOC := $(shell pkg-config --variable=libexecdir Qt6Core)/moc
GUI := Qt6Widgets Qt6Network Qt6DBus
KCM_INCLUDES := -I/usr/include/KF6/KCMUtils -I/usr/include/KF6/KCMUtilsCore -I/usr/include/KF6/KCoreAddons
KCM_LIBS := -lKF6KCMUtils -lKF6KCMUtilsCore -lKF6CoreAddons
BROKER := Qt6DBus openssl libsecret-1 gio-2.0
TRUST_TEST := Qt6DBus Qt6Test
CERT_TEST := Qt6Test openssl
CATALOG_TEST := $(CERT_TEST) sqlite3
TEST_FIXTURES := $(abspath tests/fixtures)
FLAGS := -std=c++17 -fPIC -I. $(CPPFLAGS) $(CXXFLAGS)

.PHONY: all install
all: $(OUT)/kcm_sfera.so $(OUT)/sfera-broker

$(OUT):
	mkdir -p "$@"

$(OUT)/moc_broker.cpp: broker.h | $(OUT)
	$(MOC) $(shell pkg-config --cflags Qt6DBus) "$<" -o "$@"

$(OUT)/client.moc: client.cpp kcm_sfera.json | $(OUT)
	$(MOC) $(KCM_INCLUDES) $(shell pkg-config --cflags $(GUI)) "$<" -o "$@"

$(OUT)/kcm_sfera.so: client.cpp trust_client.h $(OUT)/client.moc
	$(CXX) $(FLAGS) -shared -pthread -I"$(OUT)" $(KCM_INCLUDES) $(shell pkg-config --cflags $(GUI)) \
	    "$<" $(LDFLAGS) $(KCM_LIBS) $(shell pkg-config --libs $(GUI)) -o "$@"

$(OUT)/trust_client_test.moc: tests/trust_client_test.cpp | $(OUT)
	$(MOC) $(shell pkg-config --cflags $(TRUST_TEST)) "$<" -o "$@"

$(OUT)/trust-client-test: tests/trust_client_test.cpp trust_client.h $(OUT)/trust_client_test.moc
	$(CXX) $(FLAGS) -I"$(OUT)" $(shell pkg-config --cflags $(TRUST_TEST)) \
	    "$<" $(LDFLAGS) $(shell pkg-config --libs $(TRUST_TEST)) -o "$@"

$(OUT)/public_certificate_test.moc: tests/public_certificate_test.cpp | $(OUT)
	$(MOC) $(shell pkg-config --cflags $(CERT_TEST)) "$<" -o "$@"

$(OUT)/public-certificate-test: tests/public_certificate_test.cpp certificate.cpp certificate.h $(OUT)/public_certificate_test.moc
	$(CXX) $(FLAGS) -I"$(OUT)" $(shell pkg-config --cflags $(CERT_TEST)) \
	    -DSFERA_TEST_CA_PEM='"$(TEST_FIXTURES)/ca.pem"' \
	    $(filter %.cpp,$^) $(LDFLAGS) $(shell pkg-config --libs $(CERT_TEST)) -o "$@"

$(OUT)/machine_catalog_test.moc: tests/machine_catalog_test.cpp | $(OUT)
	$(MOC) $(shell pkg-config --cflags $(CATALOG_TEST)) "$<" -o "$@"

$(OUT)/machine-catalog-test: tests/machine_catalog_test.cpp machine_catalog.cpp machine_catalog.h certificate.cpp certificate.h $(OUT)/machine_catalog_test.moc
	$(CXX) $(FLAGS) -I"$(OUT)" $(shell pkg-config --cflags $(CATALOG_TEST)) \
	    -DSFERA_TEST_FIXTURES='"$(TEST_FIXTURES)"' \
	    $(filter %.cpp,$^) $(LDFLAGS) $(shell pkg-config --libs $(CATALOG_TEST)) -o "$@"

$(OUT)/sfera-broker: broker_main.cpp broker.cpp auth.cpp store.cpp certificate.cpp broker.h auth.h store.h certificate.h $(OUT)/moc_broker.cpp | $(OUT)
	$(CXX) $(FLAGS) $(shell pkg-config --cflags $(BROKER)) $(filter %.cpp,$^) $(LDFLAGS) $(shell pkg-config --libs $(BROKER)) -o "$@"

install: all
	install -Dm755 "$(OUT)/kcm_sfera.so" "$(DESTDIR)/usr/lib/qt6/plugins/plasma/kcms/systemsettings/kcm_sfera.so"
	install -Dm755 "$(OUT)/sfera-broker" "$(DESTDIR)/usr/libexec/sfera-broker"
	install -Dm644 ru.medusa.sfera.Credentials1.service "$(DESTDIR)/usr/share/dbus-1/services/ru.medusa.sfera.Credentials1.service"
	install -Dm644 ru.medusa.sfera.policy "$(DESTDIR)/usr/share/polkit-1/actions/ru.medusa.sfera.policy"
