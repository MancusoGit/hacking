package main

import (
	"fmt"
	"log"
	"net"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"
)

func main() {
	ifaceName := "eth0"                            // Cambiar a la interfaz de red correcta
	srcMAC, _ := net.ParseMAC("aa:bb:cc:dd:ee:ff") // Cambiar a tu MAC real
	srcIP := net.IP{192, 168, 0, 10}               // Cambiar a tu IP real

	handle, err := pcap.OpenLive(ifaceName, 65536, true, pcap.BlockForever)
	if err != nil {
		log.Fatal(err)
	}
	defer handle.Close()

	// Canal para respuestas
	packetSource := gopacket.NewPacketSource(handle, handle.LinkType())
	go func() {
		for packet := range packetSource.Packets() {
			if arpLayer := packet.Layer(layers.LayerTypeARP); arpLayer != nil {
				arpResp := arpLayer.(*layers.ARP)
				if arpResp.Operation == layers.ARPReply {
					fmt.Printf("[+] IP %v -> MAC %v\n",
						net.IP(arpResp.SourceProtAddress),
						net.HardwareAddr(arpResp.SourceHwAddress))
				}
			}
		}
	}()

	// Escanear IPs del 1 al 254
	for i := 1; i <= 254; i++ {
		dstIP := net.IPv4(192, 168, 0, byte(i)) // cambiar rango si hace falta
		sendARP(handle, srcMAC, srcIP, dstIP)
		time.Sleep(10 * time.Millisecond) // pequeño delay
	}

	// Esperar respuestas
	time.Sleep(2 * time.Second)
}

func sendARP(handle *pcap.Handle, srcMAC net.HardwareAddr, srcIP, dstIP net.IP) {
	eth := &layers.Ethernet{
		SrcMAC:       srcMAC,
		DstMAC:       net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
		EthernetType: layers.EthernetTypeARP,
	}
	arp := &layers.ARP{
		AddrType:          layers.LinkTypeEthernet,
		Protocol:          layers.EthernetTypeIPv4,
		HwAddressSize:     6,
		ProtAddressSize:   4,
		Operation:         layers.ARPRequest,
		SourceHwAddress:   []byte(srcMAC),
		SourceProtAddress: []byte(srcIP.To4()),
		DstHwAddress:      []byte{0, 0, 0, 0, 0, 0},
		DstProtAddress:    []byte(dstIP.To4()),
	}

	buf := gopacket.NewSerializeBuffer()
	opts := gopacket.SerializeOptions{}
	if err := gopacket.SerializeLayers(buf, opts, eth, arp); err != nil {
		log.Fatal(err)
	}

	if err := handle.WritePacketData(buf.Bytes()); err != nil {
		log.Println("Error enviando ARP:", err)
	}
}
