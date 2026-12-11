CXX ?= g++
OUT ?= build
MOC := $(shell pkg-config --variable=libexecdir Qt6Core)/moc
GUI := Qt6Widgets Qt6Network Qt6DBus
BROKER := Qt6DBus openssl libsecret-1 gio-2.0
FLAGS := -std=c++17 -fPIC -I. $(CPPFLAGS) $(CXXFLAGS)

.PHONY: all install
all: $(OUT)/sfera $(OUT)/sfera-broker

$(OUT):
	mkdir -p "$@"

$(OUT)/moc_broker.cpp: broker.h | $(OUT)
	$(MOC) $(shell pkg-config --cflags Qt6DBus) "$<" -o "$@"

$(OUT)/sfera: client.cpp | $(OUT)
	$(CXX) $(FLAGS) $(shell pkg-config --cflags $(GUI)) client.cpp $(LDFLAGS) $(shell pkg-config --libs $(GUI)) -o "$@"

$(OUT)/sfera-broker: broker_main.cpp broker.cpp auth.cpp store.cpp broker.h auth.h store.h $(OUT)/moc_broker.cpp | $(OUT)
	$(CXX) $(FLAGS) $(shell pkg-config --cflags $(BROKER)) $(filter %.cpp,$^) $(LDFLAGS) $(shell pkg-config --libs $(BROKER)) -o "$@"

install: all
	install -Dm755 "$(OUT)/sfera" "$(DESTDIR)/usr/bin/sfera"
	install -Dm755 "$(OUT)/sfera-broker" "$(DESTDIR)/usr/libexec/sfera-broker"
	install -Dm644 ru.medusa.sfera.Credentials1.service "$(DESTDIR)/usr/share/dbus-1/services/ru.medusa.sfera.Credentials1.service"
	install -Dm644 ru.medusa.sfera.desktop "$(DESTDIR)/usr/share/applications/ru.medusa.sfera.desktop"
	install -Dm644 ru.medusa.sfera.policy "$(DESTDIR)/usr/share/polkit-1/actions/ru.medusa.sfera.policy"
