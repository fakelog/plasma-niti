CXX ?= g++
OUT ?= build
MOC := $(shell pkg-config --variable=libexecdir Qt6Core)/moc
GUI := Qt6Widgets Qt6Network Qt6DBus
KCM_INCLUDES := -I/usr/include/KF6/KCMUtils -I/usr/include/KF6/KCMUtilsCore -I/usr/include/KF6/KCoreAddons
KCM_LIBS := -lKF6KCMUtils -lKF6KCMUtilsCore -lKF6CoreAddons
BROKER := Qt6DBus openssl libsecret-1 gio-2.0
DBUS_TEST := Qt6DBus Qt6Test
MACHINE_CLIENT_TEST := $(DBUS_TEST) Qt6Widgets Qt6Network
MACHINE_CLIENT_HEADERS := client_input.h machine_client.h machine_panel.h service_owner.h
MACHINE_PANEL_TEST_HEADERS := tests/machine_test_panel.h tests/machine_test_bus.h tests/machine_test_keys.h tests/machine_test_token.h $(MACHINE_CLIENT_HEADERS)
CERT_TEST := Qt6Test openssl
CATALOG_TEST := $(CERT_TEST) sqlite3
MACHINE := Qt6DBus openssl sqlite3 p11-kit-1
MACHINE_TEST := $(MACHINE) Qt6Test Qt6Widgets Qt6Network
MACHINE_SOURCES := machine_service.cpp machine_authorization.cpp machine_catalog.cpp machine_keys.cpp machine_pkcs11.cpp certificate.cpp
MACHINE_HEADERS := machine_service.h machine_authorization.h auth.h machine_catalog.h machine_keys.h machine_pkcs11.h certificate.h
RUST_MACHINE_SOURCES := $(subst machine_catalog.cpp,machine_catalog_rust.cpp,$(MACHINE_SOURCES))
RUST_CATALOG := $(OUT)/cargo/release/libsfera_machine_catalog.a
RUST_LIBS := $(RUST_CATALOG) -ldl -pthread -lm
TEST_FIXTURES := $(abspath tests/fixtures)
FLAGS := -std=c++17 -fPIC -I. $(CPPFLAGS) $(CXXFLAGS)
$(OUT)/machine-service-test $(OUT)/machine-service-rust-test $(OUT)/sfera-machine-certificates $(OUT)/sfera-machine-certificates-rust: FLAGS += -DSFERA_PKCS11_DIR='"$(shell pkg-config --variable=p11_module_path p11-kit-1)"'

.PHONY: all install
all: $(OUT)/kcm_sfera.so $(OUT)/sfera-broker $(OUT)/sfera-machine-certificates

$(OUT):
	mkdir -p "$@"

$(OUT)/moc_broker.cpp: broker.h | $(OUT)
	$(MOC) $(shell pkg-config --cflags Qt6DBus) "$<" -o "$@"

$(OUT)/client.moc: client.cpp kcm_sfera.json | $(OUT)
	$(MOC) $(KCM_INCLUDES) $(shell pkg-config --cflags $(GUI)) "$<" -o "$@"

$(OUT)/kcm_sfera.so: client.cpp trust_client.h $(MACHINE_CLIENT_HEADERS) $(OUT)/client.moc
	$(CXX) $(FLAGS) -shared -pthread -I"$(OUT)" $(KCM_INCLUDES) $(shell pkg-config --cflags $(GUI)) \
	    "$<" $(LDFLAGS) $(KCM_LIBS) $(shell pkg-config --libs $(GUI)) -o "$@"

$(OUT)/trust_client_test.moc: tests/trust_client_test.cpp | $(OUT)
	$(MOC) $(shell pkg-config --cflags $(DBUS_TEST)) "$<" -o "$@"

$(OUT)/trust-client-test: tests/trust_client_test.cpp tests/trust_test_bus.h trust_client.h service_owner.h $(OUT)/trust_client_test.moc
	$(CXX) $(FLAGS) -I"$(OUT)" $(shell pkg-config --cflags $(DBUS_TEST)) \
	    "$<" $(LDFLAGS) $(shell pkg-config --libs $(DBUS_TEST)) -o "$@"

$(OUT)/trust_panel_test.moc: tests/trust_panel_test.cpp | $(OUT)
	$(MOC) $(shell pkg-config --cflags $(GUI) Qt6Test) "$<" -o "$@"

$(OUT)/trust-panel-test: tests/trust_panel_test.cpp tests/trust_test_bus.h $(OUT)/trust_panel_test.moc client.cpp trust_client.h $(MACHINE_CLIENT_HEADERS) $(OUT)/client.moc
	$(CXX) $(FLAGS) -pthread -I"$(OUT)" $(KCM_INCLUDES) $(shell pkg-config --cflags $(GUI) Qt6Test) \
	    "$<" $(LDFLAGS) $(KCM_LIBS) $(shell pkg-config --libs $(GUI) Qt6Test) -o "$@"

$(OUT)/personal_%_test.moc: tests/personal_%_test.cpp | $(OUT)
	$(MOC) $(shell pkg-config --cflags $(GUI) Qt6Test) "$<" -o "$@"

$(OUT)/personal-%-test: tests/personal_%_test.cpp tests/personal_test_bus.h tests/personal_test_panel.h $(OUT)/personal_%_test.moc client.cpp trust_client.h $(MACHINE_CLIENT_HEADERS) $(OUT)/client.moc
	$(CXX) $(FLAGS) -pthread -I"$(OUT)" $(KCM_INCLUDES) $(shell pkg-config --cflags $(GUI) Qt6Test) \
	    -DSFERA_TEST_FIXTURES='"$(TEST_FIXTURES)"' \
	    "$<" $(LDFLAGS) $(KCM_LIBS) $(shell pkg-config --libs $(GUI) Qt6Test) -o "$@"

$(OUT)/machine_client_test.moc: tests/machine_client_test.cpp | $(OUT)
	$(MOC) $(shell pkg-config --cflags $(MACHINE_CLIENT_TEST)) "$<" -o "$@"

$(OUT)/machine-client-test: tests/machine_client_test.cpp $(MACHINE_PANEL_TEST_HEADERS) $(OUT)/machine_client_test.moc
	$(CXX) $(FLAGS) -I"$(OUT)" $(shell pkg-config --cflags $(MACHINE_CLIENT_TEST)) \
	    -DSFERA_TEST_FIXTURES='"$(TEST_FIXTURES)"' \
	    "$<" $(LDFLAGS) $(shell pkg-config --libs $(MACHINE_CLIENT_TEST)) -o "$@"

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

$(OUT)/moc_machine_service.cpp: machine_service.h | $(OUT)
	$(MOC) $(shell pkg-config --cflags $(MACHINE)) "$<" -o "$@"

$(OUT)/machine_service_test.moc: tests/machine_service_test.cpp | $(OUT)
	$(MOC) $(shell pkg-config --cflags $(MACHINE_TEST)) "$<" -o "$@"

$(OUT)/machine-service-test: tests/machine_service_test.cpp $(MACHINE_PANEL_TEST_HEADERS) $(MACHINE_SOURCES) $(MACHINE_HEADERS) $(OUT)/moc_machine_service.cpp $(OUT)/machine_service_test.moc
	$(CXX) $(FLAGS) -I"$(OUT)" $(shell pkg-config --cflags $(MACHINE_TEST)) \
	    -DSFERA_TEST_FIXTURES='"$(TEST_FIXTURES)"' \
	    $(filter %.cpp,$^) $(LDFLAGS) $(shell pkg-config --libs $(MACHINE_TEST)) -o "$@"

$(OUT)/sfera-machine-certificates: machine_main.cpp $(MACHINE_SOURCES) $(MACHINE_HEADERS) $(OUT)/moc_machine_service.cpp
	$(CXX) $(FLAGS) $(shell pkg-config --cflags $(MACHINE)) \
	    $(filter %.cpp,$^) $(LDFLAGS) $(shell pkg-config --libs $(MACHINE)) -o "$@"

$(RUST_CATALOG): catalog/Cargo.toml catalog/Cargo.lock $(wildcard catalog/src/*.rs) | $(OUT)
	cargo build --manifest-path catalog/Cargo.toml --locked --release --target-dir "$(abspath $(OUT))/cargo"

$(OUT)/sfera-machine-certificates-rust: machine_main.cpp $(RUST_MACHINE_SOURCES) $(MACHINE_HEADERS) $(OUT)/moc_machine_service.cpp $(RUST_CATALOG)
	$(CXX) $(FLAGS) -DSFERA_RUST_CATALOG $(shell pkg-config --cflags $(MACHINE)) \
	    $(filter %.cpp,$^) $(LDFLAGS) $(RUST_LIBS) $(shell pkg-config --libs $(MACHINE)) -o "$@"

$(OUT)/machine-service-rust-test: tests/machine_service_test.cpp $(MACHINE_PANEL_TEST_HEADERS) $(RUST_MACHINE_SOURCES) $(MACHINE_HEADERS) $(OUT)/moc_machine_service.cpp $(OUT)/machine_service_test.moc $(RUST_CATALOG)
	$(CXX) $(FLAGS) -DSFERA_RUST_CATALOG -I"$(OUT)" $(shell pkg-config --cflags $(MACHINE_TEST)) \
	    -DSFERA_TEST_FIXTURES='"$(TEST_FIXTURES)"' \
	    $(filter %.cpp,$^) $(LDFLAGS) $(RUST_LIBS) $(shell pkg-config --libs $(MACHINE_TEST)) -o "$@"

$(OUT)/machine-catalog-rust-test: tests/machine_catalog_test.cpp machine_catalog_rust.cpp machine_catalog.h certificate.cpp certificate.h $(OUT)/machine_catalog_test.moc $(RUST_CATALOG)
	$(CXX) $(FLAGS) -DSFERA_RUST_CATALOG -I"$(OUT)" $(shell pkg-config --cflags $(CATALOG_TEST)) \
	    -DSFERA_TEST_FIXTURES='"$(TEST_FIXTURES)"' \
	    $(filter %.cpp,$^) $(LDFLAGS) $(RUST_LIBS) $(shell pkg-config --libs $(CATALOG_TEST)) -o "$@"

$(OUT)/compat/machine_catalog_test.moc: tests/machine_catalog_test.cpp | $(OUT)
	mkdir -p "$(OUT)/compat"
	$(MOC) -DSFERA_CATALOG_COMPAT $(shell pkg-config --cflags $(CATALOG_TEST)) "$<" -o "$@"

$(OUT)/machine-catalog-compat-test: tests/machine_catalog_test.cpp machine_catalog.cpp machine_catalog_rust.cpp machine_catalog.h certificate.cpp certificate.h $(OUT)/compat/machine_catalog_test.moc $(RUST_CATALOG)
	$(CXX) $(FLAGS) -DSFERA_CATALOG_COMPAT -I"$(OUT)/compat" $(shell pkg-config --cflags $(CATALOG_TEST)) \
	    -DSFERA_TEST_FIXTURES='"$(TEST_FIXTURES)"' \
	    $(filter %.cpp,$^) $(LDFLAGS) $(RUST_LIBS) $(shell pkg-config --libs $(CATALOG_TEST)) -o "$@"

$(OUT)/sfera-broker: broker_main.cpp broker.cpp auth.cpp store.cpp certificate.cpp broker.h auth.h store.h certificate.h $(OUT)/moc_broker.cpp | $(OUT)
	$(CXX) $(FLAGS) $(shell pkg-config --cflags $(BROKER)) $(filter %.cpp,$^) $(LDFLAGS) $(shell pkg-config --libs $(BROKER)) -o "$@"

install: all
	install -Dm755 "$(OUT)/kcm_sfera.so" "$(DESTDIR)/usr/lib/qt6/plugins/plasma/kcms/systemsettings/kcm_sfera.so"
	install -Dm755 "$(OUT)/sfera-broker" "$(DESTDIR)/usr/libexec/sfera-broker"
	install -Dm755 "$(OUT)/sfera-machine-certificates" "$(DESTDIR)/usr/libexec/sfera-machine-certificates"
	install -Dm644 ru.medusa.sfera.Credentials1.service "$(DESTDIR)/usr/share/dbus-1/services/ru.medusa.sfera.Credentials1.service"
	install -Dm644 ru.medusa.sfera.policy "$(DESTDIR)/usr/share/polkit-1/actions/ru.medusa.sfera.policy"
	install -Dm644 ru.medusa.sfera.MachineCertificates1.conf "$(DESTDIR)/usr/share/dbus-1/system.d/ru.medusa.sfera.MachineCertificates1.conf"
	install -Dm644 ru.medusa.sfera.MachineCertificates1.service "$(DESTDIR)/usr/share/dbus-1/system-services/ru.medusa.sfera.MachineCertificates1.service"
	install -Dm644 ru.medusa.sfera.machine.policy "$(DESTDIR)/usr/share/polkit-1/actions/ru.medusa.sfera.machine.policy"
	install -Dm644 49-sfera-niti.rules "$(DESTDIR)/usr/share/polkit-1/rules.d/49-sfera-niti.rules"
	install -Dm644 systemd/sfera-machine-certificates.service "$(DESTDIR)/usr/lib/systemd/system/sfera-machine-certificates.service"
	install -Dm644 systemd/sfera-sysusers.conf "$(DESTDIR)/usr/lib/sysusers.d/sfera-machine.conf"
	install -Dm644 systemd/sfera-tmpfiles.conf "$(DESTDIR)/usr/lib/tmpfiles.d/sfera-machine.conf"
