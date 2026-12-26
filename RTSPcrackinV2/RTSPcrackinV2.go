package main

import (
	"bufio"
	"bytes"
	"crypto/md5"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/gopacket/gopacket/pcapgo"
	"github.com/gopacket/gopacket/reassembly"
)

func help_us() {
	fmt.Println(`
Usage: RTSPcrackinV2 [OPTIONS]

Options:
    --dump -i <pcap file> -d <output dir>                   Parse RTSP traffic from a .pcap/.pcapng file

        -i <pcap file>                                     .pcap/.pcapng file with RTSP traffic
        -d <output dir>                                    Directory for <pcap>.dump / <pcap>.basic
        -p <port>                                          RTSP port for parsing (default 554)
-----------------------------------------------------------------------------------------------------------
    --crack -d <dump file> -w <wordlist> -o <output dir>   Crack passwords using parsed logins

        -d <dump file>                                     File containing logins parsed by --dump
        -w <wordlist file>                                 File containing all passwords to try
        -o <output dir>                                    Directory for <dump>.cracked
        -b <Int>                                           Buffer read size in MB for password-list (1-256, default 32MB)
-----------------------------------------------------------------------------------------------------------
    --help                                                 Show this help message`)
}

// ---------------------------------------------------------------- dump

type packetSource interface {
	ReadPacketData() ([]byte, gopacket.CaptureInfo, error)
	LinkType() layers.LinkType
}

func openPcapReader(f *os.File) (packetSource, error) {
	var magic [4]byte
	if _, err := io.ReadFull(f, magic[:]); err != nil {
		return nil, err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	if binary.LittleEndian.Uint32(magic[:]) == 0x0a0d0d0a {
		return pcapgo.NewNgReader(f, pcapgo.DefaultNgReaderOptions)
	}
	return pcapgo.NewReader(f)
}

type captureCtx struct {
	ci gopacket.CaptureInfo
}

func (c *captureCtx) GetCaptureInfo() gopacket.CaptureInfo {
	return c.ci
}

type rtspStream struct {
	c2s []byte
	s2c []byte
}

type streamFactory struct {
	streams []*rtspStream
}

func (f *streamFactory) New(netFlow, tcpFlow gopacket.Flow, tcp *layers.TCP, ac reassembly.AssemblerContext) reassembly.Stream {
	s := &rtspStream{}
	f.streams = append(f.streams, s)
	return s
}

func (s *rtspStream) Accept(tcp *layers.TCP, ci gopacket.CaptureInfo, dir reassembly.TCPFlowDirection, nextSeq reassembly.Sequence, start *bool, ac reassembly.AssemblerContext) bool {
	return true
}

func (s *rtspStream) ReassembledSG(sg reassembly.ScatterGather, ac reassembly.AssemblerContext) {
	length, _ := sg.Lengths()
	if length <= 0 {
		return
	}
	data := sg.Fetch(length)
	dir, _, _, _ := sg.Info()
	if dir == reassembly.TCPDirClientToServer {
		s.c2s = append(s.c2s, data...)
	} else {
		s.s2c = append(s.s2c, data...)
	}
}

func (s *rtspStream) ReassemblyComplete(ac reassembly.AssemblerContext) bool {
	return true
}

func parseDigestParams(s string) map[string]string {
	params := make(map[string]string)
	i := 0
	for i < len(s) {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t' || s[i] == ',') {
			i++
		}
		nameStart := i
		for i < len(s) && s[i] != '=' {
			i++
		}
		if i >= len(s) {
			break
		}
		name := strings.ToLower(strings.TrimSpace(s[nameStart:i]))
		i++
		if i < len(s) && s[i] == '"' {
			i++
			var b strings.Builder
			for i < len(s) && s[i] != '"' {
				if s[i] == '\\' && i+1 < len(s) {
					i++
				}
				b.WriteByte(s[i])
				i++
			}
			if i < len(s) {
				i++
			}
			params[name] = b.String()
		} else {
			valueStart := i
			for i < len(s) && s[i] != ',' {
				i++
			}
			params[name] = strings.TrimSpace(s[valueStart:i])
		}
	}
	return params
}

func splitHeaderLines(block []byte) []string {
	s := string(block)
	if strings.Contains(s, "\r\n") {
		return strings.Split(s, "\r\n")
	}
	return strings.Split(s, "\n")
}

func parseRTSPStream(data []byte, handle func(method, uri, auth string)) {
	for len(data) > 0 {
		if data[0] == '$' && len(data) >= 4 {
			n := int(binary.BigEndian.Uint16(data[2:4]))
			if 4+n > len(data) {
				return
			}
			data = data[4+n:]
			continue
		}

		idx := bytes.Index(data, []byte("\r\n\r\n"))
		sep := 4
		if idx < 0 {
			idx = bytes.Index(data, []byte("\n\n"))
			sep = 2
		}
		if idx < 0 {
			return
		}

		block := data[:idx]
		rest := data[idx+sep:]
		lines := splitHeaderLines(block)
		if len(lines) == 0 {
			data = rest
			continue
		}

		fields := strings.Fields(lines[0])
		isRTSP := len(fields) >= 3 && strings.HasPrefix(strings.ToUpper(fields[len(fields)-1]), "RTSP/")
		method, uri := "", ""
		if isRTSP {
			method, uri = fields[0], fields[1]
		}

		headers := make(map[string]string)
		for _, ln := range lines[1:] {
			c := strings.IndexByte(ln, ':')
			if c <= 0 {
				continue
			}
			name := strings.ToLower(strings.TrimSpace(ln[:c]))
			headers[name] = strings.TrimSpace(ln[c+1:])
		}

		bodyLen := 0
		if cl, ok := headers["content-length"]; ok {
			bodyLen, _ = strconv.Atoi(strings.TrimSpace(cl))
		}

		if isRTSP {
			if auth, ok := headers["authorization"]; ok && auth != "" {
				handle(method, uri, auth)
			}
		}

		if bodyLen > 0 {
			if bodyLen > len(rest) {
				return
			}
			data = rest[bodyLen:]
		} else {
			data = rest
		}
	}
}

func RTSPDump(pcapFile, outDir, port string) error {
	portNum, err := strconv.Atoi(port)
	if err != nil || portNum < 1 || portNum > 65535 {
		return fmt.Errorf("invalid RTSP port %q", port)
	}

	if err := os.MkdirAll(outDir, 0755); err != nil {
		return fmt.Errorf("create output directory: %w", err)
	}
	base := strings.TrimSuffix(filepath.Base(pcapFile), filepath.Ext(pcapFile))
	dumpFile := filepath.Join(outDir, base+".dump")
	basic_dumpFile := filepath.Join(outDir, base+".basic")

	logger := log.New(os.Stdout, "", log.LstdFlags)
	logger.Println("Starting...")
	logger.Printf("Processing file: %s", pcapFile)

	pcap, err := os.Open(pcapFile)
	if err != nil {
		return fmt.Errorf("open pcap: %w", err)
	}
	defer pcap.Close()

	dump, err := os.OpenFile(dumpFile, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return fmt.Errorf("create dump file: %w", err)
	}
	defer dump.Close()
	writer := bufio.NewWriter(dump)
	defer writer.Flush()

	basic_dump, err := os.OpenFile(basic_dumpFile, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return fmt.Errorf("create basic dump file: %w", err)
	}
	defer basic_dump.Close()
	basic_writer := bufio.NewWriter(basic_dump)
	defer basic_writer.Flush()

	src, err := openPcapReader(pcap)
	if err != nil {
		return fmt.Errorf("read pcap header: %w", err)
	}

	factory := &streamFactory{}
	assembler := reassembly.NewAssembler(reassembly.NewStreamPool(factory))

	countBasic := 0
	countDigest := 0
	packets := 0

	for {
		data, ci, err := src.ReadPacketData()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("read packet: %w", err)
		}
		packets++

		packet := gopacket.NewPacket(data, src.LinkType(), gopacket.DecodeOptions{Lazy: true, NoCopy: true})
		if packet.ErrorLayer() != nil {
			continue
		}
		netLayer := packet.NetworkLayer()
		if netLayer == nil {
			continue
		}
		tcpLayer := packet.Layer(layers.LayerTypeTCP)
		if tcpLayer == nil {
			continue
		}
		tcp, ok := tcpLayer.(*layers.TCP)
		if !ok {
			continue
		}
		if int(tcp.SrcPort) != portNum && int(tcp.DstPort) != portNum {
			continue
		}
		assembler.AssembleWithContext(netLayer.NetworkFlow(), tcp, &captureCtx{ci: ci})
	}
	assembler.FlushAll()

	handle := func(method, uri, auth string) {
		lower := strings.ToLower(auth)
		switch {
		case strings.HasPrefix(lower, "basic "):
			token := strings.TrimSpace(auth[len("basic "):])
			decoded, err := base64.StdEncoding.DecodeString(token)
			if err != nil {
				fmt.Fprintf(os.Stderr, "warning: invalid Basic base64: %v\n", err)
				return
			}
			host := uri
			if len(uri) >= 7 && strings.EqualFold(uri[:7], "rtsp://") {
				host = uri[7:]
			}
			fmt.Fprintf(basic_writer, "rtsp://%s@%s\n", decoded, host)
			countBasic++
		case strings.HasPrefix(lower, "digest "):
			params := parseDigestParams(auth[len("digest "):])
			login := params["username"]
			if login == "" {
				return
			}
			digestURI := params["uri"]
			if digestURI == "" {
				digestURI = uri
			}
			fmt.Fprintf(writer, "%s\"%s\"%s\"%s\"%s\"%s\n",
				login, params["realm"], method, digestURI, params["nonce"], params["response"])
			countDigest++
		}
	}

	for _, s := range factory.streams {
		parseRTSPStream(s.c2s, handle)
		parseRTSPStream(s.s2c, handle)
	}

	logger.Printf("Read %d packets, %d TCP streams", packets, len(factory.streams))
	logger.Printf("Finished parsing pcap file: %s in output file: %s\nFound: %d digest dumps and %d basic dumps",
		pcapFile, dumpFile, countDigest, countBasic)

	return nil
}

// ---------------------------------------------------------------- crack

func RTSPCrack_single(dumpFile, passwordFile, outDir string, BufferSize int) {

	var count_Passwords = 0
	var readBufferSize = 1024 * 1024 * BufferSize
	if err := os.MkdirAll(outDir, 0755); err != nil {
		fmt.Printf("Error creating output directory: %v\n", err)
		return
	}
	base := strings.TrimSuffix(filepath.Base(dumpFile), filepath.Ext(dumpFile))
	outputFile := filepath.Join(outDir, base+".cracked")
	logger := log.New(os.Stdout, "", log.LstdFlags)
	logger.Println("Starting...")
	logger.Printf("Processing dump file: %s", dumpFile)
	logger.Printf("Processing password file: %s", passwordFile)
	logger.Printf("Output file: %s", outputFile)
	logger.Printf("Buffer size: %d MB", readBufferSize/1024/1024)
	startTime := time.Now()
	logger.Printf("Processing...\n")
	out, err := os.OpenFile(outputFile, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		fmt.Printf("Error creating output file: %v\n", err)
		return
	}
	defer out.Close()

	writer := bufio.NewWriter(out)
	defer writer.Flush()

	dump, err := os.Open(dumpFile)
	if err != nil {
		fmt.Println("Error reading dump file:", err)
		return
	}
	defer dump.Close()

	var lastCheckedPasswords int32
	var totalCheckedPasswords int32
	go func() {
		for {
			select {
			case <-time.After(60 * time.Second):
				logger.Printf("Current speed: %s p/s", humanRate(float64(atomic.SwapInt32(&lastCheckedPasswords, 0))/60))
			}
		}
	}()

	passwords, err := os.Open(passwordFile)
	if err != nil {
		fmt.Println("Error reading password file:", err)
		return
	}
	defer passwords.Close()

	passwordsReader := bufio.NewReaderSize(passwords, readBufferSize)

	scanner_dump := bufio.NewScanner(dump)
	for scanner_dump.Scan() {
		line := scanner_dump.Text()
		if line == "" {
			continue
		}

		parts := strings.Split(line, "\"")
		if len(parts) < 6 {
			fmt.Println("Error: Incomplete entry in dump file")
			continue
		}
		login, realm, method, uri, nonce, response := parts[0], parts[1], parts[2], parts[3], parts[4], parts[5]

		A2 := fmt.Sprintf("%s:%s", method, uri)
		HA2 := md5Hash(A2)
		response = strings.TrimSpace(response)

		if _, err := passwords.Seek(0, io.SeekStart); err != nil {
			fmt.Println("Error reading password file:", err)
			return
		}
		passwordsReader.Reset(passwords)

		for {
			password, readErr := passwordsReader.ReadString('\n')
			if readErr != nil && readErr != io.EOF {
				fmt.Println("Error reading password file:", readErr)
				return
			}
			if password == "" && readErr == io.EOF {
				break
			}

			password = stripEOL(password)
			atomic.AddInt32(&lastCheckedPasswords, 1)
			atomic.AddInt32(&totalCheckedPasswords, 1)
			A1 := fmt.Sprintf("%s:%s:%s", login, realm, password)
			HA1 := md5Hash(A1)
			calcResponse := md5Hash(fmt.Sprintf("%s:%s:%s", HA1, nonce, HA2))
			calcResponse = strings.TrimSpace(calcResponse)

			if calcResponse == response {
				logger.Printf("Found creds: %s:%s for %s\n", login, password, uri)
				host := uri
				if len(uri) >= 7 && strings.EqualFold(uri[:7], "rtsp://") {
					host = uri[7:]
				}
				fmt.Fprintf(writer, "rtsp://%s:%s@%s\n", login, password, host)
				if err := writer.Flush(); err != nil {
					fmt.Println("Error writing output file:", err)
				}
				count_Passwords++
				break
			}

			if readErr == io.EOF {
				break
			}
		}
	}

	elapsedTime := time.Since(startTime).Seconds()
	speedPerSecond := 0.0
	if elapsedTime > 0 {
		speedPerSecond = float64(totalCheckedPasswords) / elapsedTime
	}
	logger.Printf("Final speed: %s p/s", humanRate(speedPerSecond))

	logger.Printf("Found: %d password(s) in dump file: %s", count_Passwords, dumpFile)
	logger.Printf("Elapsed time: %.0f seconds", elapsedTime)

	if err := scanner_dump.Err(); err != nil {
		fmt.Println("Error reading from dump file:", err)
	}
}

func stripEOL(s string) string {
	s = strings.TrimSuffix(s, "\n")
	s = strings.TrimSuffix(s, "\r")
	return s
}

func humanRate(n float64) string {
	switch {
	case n >= 1e9:
		return fmt.Sprintf("%.1fB", n/1e9)
	case n >= 1e6:
		return fmt.Sprintf("%.1fM", n/1e6)
	case n >= 1e3:
		return fmt.Sprintf("%.1fK", n/1e3)
	default:
		return fmt.Sprintf("%.0f", n)
	}
}

func md5Hash(s string) string {
	h := md5.Sum([]byte(s))
	return hex.EncodeToString(h[:])
}

func main() {

	if len(os.Args) < 2 {
		help_us()
		return
	}

	switch os.Args[1] {
	case "--dump":
		pcapFile := flag.String("i", "", ".pcap/.pcapng file with RTSP traffic")
		outDir := flag.String("d", "", "Directory for <pcap>.dump / <pcap>.basic")
		port := flag.String("p", "554", "RTSP port for parsing")
		flag.CommandLine.Parse(os.Args[2:])

		if *pcapFile == "" || *outDir == "" {
			fmt.Println("Error: Missing required arguments.")
			help_us()
			return
		}
		if err := RTSPDump(*pcapFile, *outDir, *port); err != nil {
			fmt.Fprintln(os.Stderr, "Error:", err)
			os.Exit(1)
		}

	//Crack function
	case "--crack":
		dumpFile := flag.String("d", "", "File containing logins parsed by --dump")
		passwordFile := flag.String("w", "", "File containing all passwords to try")
		outDir := flag.String("o", "", "Directory for <dump>.cracked")
		BufferSize := flag.Int("b", 32, "Buffer read size in MB for password-list")
		flag.CommandLine.Parse(os.Args[2:])

		if *dumpFile == "" || *passwordFile == "" || *outDir == "" {
			fmt.Println("Error: Missing required arguments.")
			help_us()
			return
		}
		if *BufferSize < 1 || *BufferSize > 256 {
			fmt.Fprintln(os.Stderr, "Error: -b must be between 1 and 256 (MB)")
			os.Exit(1)
		}
		RTSPCrack_single(*dumpFile, *passwordFile, *outDir, *BufferSize)

	case "--help":
		help_us()
	default:
		help_us()
	}
}
