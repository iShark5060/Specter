package scan

// echoReply matches ICMP_ECHO_REPLY from iphlpapi on amd64.
// The Windows ping path reads Status, RoundTripTime, and TTL by these offsets.
type echoReply struct {
	Address       uint32
	Status        uint32
	RoundTripTime uint32
	DataSize      uint16
	Reserved      uint16
	Data          uintptr
	TTL           uint8
	TOS           uint8
	Flags         uint8
	OptionsSize   uint8
	OptionsData   uintptr
}
