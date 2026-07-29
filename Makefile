# cancheck — passive CAN sniffer/checker for Moxa ioPAC 8600
#
# Pure SocketCAN: no Moxa RTU libraries required. That is deliberate — using the
# Moxa CAN API would open/own the port and conflict with whatever already holds
# the slcan interface. SocketCAN raw sockets are multi-listener, so this tool can
# attach read-only alongside the process that owns the port.

CROSS   := arm-linux-gnueabihf-
CXX     := $(CROSS)g++
STRIP   := $(CROSS)strip

SRCS    := $(wildcard *.cpp)
TARGET  := cancheck

CXXFLAGS_REL := -Wall -Wextra -O2 -std=c++11
CXXFLAGS_DBG := -Wall -Wextra -O0 -ggdb -std=c++11

all: release debug

release: $(SRCS)
	$(CXX) $(CXXFLAGS_REL) -o $(TARGET) $^
	$(STRIP) $(TARGET)

debug: $(SRCS)
	$(CXX) $(CXXFLAGS_DBG) -o $(TARGET)-debug $^

# Build on the host (x86) for quick logic checks — SocketCAN is arch-independent.
host: $(SRCS)
	g++ $(CXXFLAGS_REL) -o $(TARGET)-host $^

clean:
	rm -f $(TARGET) $(TARGET)-debug $(TARGET)-host

.PHONY: all release debug host clean
