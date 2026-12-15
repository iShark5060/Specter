<img src="assets/specter.png" width="64" height="64" alt="">

# Specter

Specter is a Windows scanner for private IPv4 networks. It lists hosts that answer, then fills in open ports, the service on each port, a best guess at the operating system, and uptime when a device answers SNMP.

Start and end have to sit in the same private block: 10.0.0.0/8, 172.16.0.0/12, or 192.168.0.0/16. Anything else is rejected and nothing is sent there. When this computer has a private address, the fields open on the /24 around it. The end field keeps following the start field until you edit it.

Host discovery is a short ping plus a few common ports, so the list shows up first. Open ports stay folded under each host.

```
go build -o specter.exe ./cmd/specter
```

From another OS:

```
GOOS=windows GOARCH=amd64 go build -o specter.exe ./cmd/specter
```
