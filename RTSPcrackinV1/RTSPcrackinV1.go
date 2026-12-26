package main

import (
	"bufio"
	"crypto/md5"
	"encoding/base64"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"time"
)

func help_us() {
	fmt.Println(`
Usage: RTSPcracken [OPTIONS]

Options:
    --dump -i <pcap file> -d <output dir>                   Parse RTSP traffic from a .pcap file

        -i <pcap file>                                     .pcap-file with RTSP traffic
        -d <output dir>                                    Directory for <pcap>.dump / <pcap>.basic
        -p <port>                                          Port for parsing (default 554)
-----------------------------------------------------------------------------------------------------------    
    --crack -d <dump file> -w <wordlist> -o <output dir>   Crack passwords using parsed logins
    
        -d <dump file>                                     File containing logins parsed by --dump 
        -w <wordlist file>                                 File containing all passwords to try
    	-o <output dir>                                    Directory for <dump>.cracked
        -b <Int>                                           Buffer read size in MB for password-list (1-256, default 32MB)
-----------------------------------------------------------------------------------------------------------    
    --help                                                 Show this help message`)
}

var (
	reDigest_Auth = regexp.MustCompile(`(?i)Authorization:\s*Digest`)
	reRTSPmethod  = regexp.MustCompile(`(?i)RTSP:\s*([A-Z_]+)\s+rtsp`)
	reLogin       = regexp.MustCompile(`(?i)username="([^"]+)"`)
	reRealm       = regexp.MustCompile(`(?i)realm="([^"]+)"`)
	reNonce       = regexp.MustCompile(`(?i)nonce="([^"]+)"`)
	reURI         = regexp.MustCompile(`(?i)uri="([^"]+)"`)
	reResponse    = regexp.MustCompile(`(?i)response="([^"]+)"`)

	reBasic_auth = regexp.MustCompile(`(?i)Authorization:\s*Basic\s*`)
	rebasicAuth  = regexp.MustCompile(`(?i)Authorization:\s*Basic\s*([A-Za-z0-9+/=]+)`)
	reBasicURI   = regexp.MustCompile(`(?i)rtsp:[^ ]*`)
)

// DUMP processing

func RTSPDump(pcapFile, outDir, port string) error {

	if err := os.MkdirAll(outDir, 0755); err != nil {
		fmt.Printf("Error creating output directory: %v\n", err)
		return err
	}
	base := strings.TrimSuffix(filepath.Base(pcapFile), filepath.Ext(pcapFile))
	dumpFile := filepath.Join(outDir, base+".dump")
	basic_dumpFile := filepath.Join(outDir, base+".basic")

	var (
		count_Basic  = 0
		count_Digest = 0
	)

	logger := log.New(os.Stdout, "", log.LstdFlags)
	logger.Println("Starting...")
	logger.Printf("Processing file: %s", pcapFile)

	pcap, err := os.Open(pcapFile)
	if err != nil {
		fmt.Printf("Error opening file %s: %v\n", pcapFile, err)
		return err
	}
	defer pcap.Close()

	// Create dump-file to write
	dump, err := os.Create(dumpFile)
	if err != nil {
		fmt.Printf("Error creating dump file: %v\n", err)
		return err
	}
	defer dump.Close()

	writer := bufio.NewWriter(dump)
	defer writer.Flush()

	basic_dump, err := os.Create(basic_dumpFile)
	if err != nil {
		fmt.Printf("Error creating basic_dump file: %v\n", err)
		return err
	}
	defer basic_dump.Close()

	basic_writer := bufio.NewWriter(basic_dump)
	defer basic_writer.Flush()

	// Process the pcap file using tcpdump
	cmd := exec.Command("tcpdump", "-r", pcapFile, "-A", "-nn", "-s", "0", "port", port)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		fmt.Printf("%v\n", err)
		return err
	}
	if err := cmd.Start(); err != nil {
		fmt.Printf("%v\n", err)
		return err
	}

	scanner := bufio.NewScanner(stdout)
	method := ""
	uriBasic := ""

	// Read lines from stdout
	for scanner.Scan() {
		line := scanner.Text()

		// Check if the current line is empty for detection method of digest auth 
		// and rtsp uri of basic auth (empty line signalize about end of packet)
		if line == "" {
			method = ""
			uriBasic = ""
			continue
		}

		// PROCESSING DIGES AUTH
		// Extract the RTSP digest auth method from the line if present
		rtspMethod := extractRTSPMethod(line)
		if rtspMethod != "" {
			method = rtspMethod
		}

		// Parsing Digest Auth
		if reDigest_Auth.MatchString(line) {
			login, realm, nonce, uri, response := extractDigestAuth(line)
			if login != "" {
				// Print data to stdout
				//fmt.Printf("Method: %s\nLogin: %s\nRealm: %s\nNonce: %s\nURI: %s\nResponse: %s\n-----------------------------------------------\n",
				//	method, login, realm, nonce, uri, response)

				// Write data to digest dump file
				fmt.Fprintf(writer, "%s\"%s\"%s\"%s\"%s\"%s\n", login, realm, method, uri, nonce, response)
				count_Digest++
			}
		}

		// PROCESSING BASIC AUTH
		BasicURI := extractBasicURI(line)
		if BasicURI != "" {
			uriBasic = BasicURI
		}

		//Parsing Basic Auth
		if reBasic_auth.MatchString(line) {
			basicAuth, dBasicAuth, err := extractBasicAuth(line)
			if err != nil {
				fmt.Printf("%v\n", err)
				continue
			}
			if basicAuth != "" && len(uriBasic) >= 7 {
				//fmt.Printf("Found %s | \033[1m\033[92m%s\n\033[0mfor %s\n", basicAuth, string(dBasicAuth), uriBasic)
				fmt.Fprintf(basic_writer, "rtsp://%s@%s\n", dBasicAuth, uriBasic[7:])
				count_Basic++
			}
		}

	}

	if err := scanner.Err(); err != nil {
		return err
	}
	logger.Printf("Finished parsing pcap file: %s in output file: %s\nFound: %d digest dumps and %d basic dumps", pcapFile, dumpFile, count_Digest, count_Basic)

	return cmd.Wait()
}

func extractRTSPMethod(line string) string {
	match := reRTSPmethod.FindStringSubmatch(line)
	if len(match) > 1 {
		return match[1]
	}
	return ""
}

func extractDigestAuth(line string) (login, realm, nonce, uri, response string) {
	if match := reLogin.FindStringSubmatch(line); len(match) > 1 {
		login = match[1]
	}
	if match := reRealm.FindStringSubmatch(line); len(match) > 1 {
		realm = match[1]
	}
	if match := reNonce.FindStringSubmatch(line); len(match) > 1 {
		nonce = match[1]
	}
	if match := reURI.FindStringSubmatch(line); len(match) > 1 {
		uri = match[1]
	}
	if match := reResponse.FindStringSubmatch(line); len(match) > 1 {
		response = match[1]
	}
	return
}

func extractBasicAuth(line string) (basicAuth, dBasicAuth string, err error) {
	if match := rebasicAuth.FindStringSubmatch(line); len(match) > 1 {
		basicAuth = match[1]
		decoderBasic, decodeERROR := base64.StdEncoding.DecodeString(basicAuth)
		if decodeERROR != nil {
			return basicAuth, "", decodeERROR
		}
		dBasicAuth = string(decoderBasic)
	}
	return basicAuth, dBasicAuth, nil
}

func extractBasicURI(line string) string {
	match := reBasicURI.FindStringSubmatch(line)
	if len(match) > 0 {
		return match[0]
	}
	return ""
}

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
	out, err := os.Create(outputFile)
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
		pcapFile := flag.String("i", "", ".pcap-file with RTSP traffic")
		outDir := flag.String("d", "", "Directory for <pcap>.dump / <pcap>.basic")
		port := flag.String("p", "554", "Port for parsing")
		flag.CommandLine.Parse(os.Args[2:])

		if *pcapFile == "" || *outDir == "" {
			fmt.Println("Error: Missing required arguments.")
			help_us()
			return
		}
		RTSPDump(*pcapFile, *outDir, *port)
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
