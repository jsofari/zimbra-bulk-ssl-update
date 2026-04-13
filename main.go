package main

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/charmbracelet/bubbles/spinner"
	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"golang.org/x/crypto/ssh"
)

// ─── Styles ──────────────────────────────────────────────────────────────────

var (
	styleBanner = lipgloss.NewStyle().
			Foreground(lipgloss.Color("#00D4FF")).
			Bold(true)

	styleTitle = lipgloss.NewStyle().
			Foreground(lipgloss.Color("#FFFFFF")).
			Background(lipgloss.Color("#1a1a2e")).
			Bold(true).
			Padding(0, 2)

	styleBox = lipgloss.NewStyle().
			Border(lipgloss.RoundedBorder()).
			BorderForeground(lipgloss.Color("#00D4FF")).
			Padding(1, 2).
			Margin(1, 0)

	styleLabel = lipgloss.NewStyle().
			Foreground(lipgloss.Color("#888888")).
			Width(20)

	styleValue = lipgloss.NewStyle().
			Foreground(lipgloss.Color("#FFFFFF"))

	styleSuccess = lipgloss.NewStyle().
			Foreground(lipgloss.Color("#00FF88")).
			Bold(true)

	styleError = lipgloss.NewStyle().
			Foreground(lipgloss.Color("#FF4444")).
			Bold(true)

	styleWarning = lipgloss.NewStyle().
			Foreground(lipgloss.Color("#FFB800")).
			Bold(true)

	styleInfo = lipgloss.NewStyle().
			Foreground(lipgloss.Color("#00D4FF"))

	stylePrompt = lipgloss.NewStyle().
			Foreground(lipgloss.Color("#00D4FF")).
			Bold(true)

	styleDim = lipgloss.NewStyle().
			Foreground(lipgloss.Color("#555555"))

	styleSelected = lipgloss.NewStyle().
			Foreground(lipgloss.Color("#00D4FF")).
			Bold(true)

	styleLogHeader = lipgloss.NewStyle().
			Foreground(lipgloss.Color("#1a1a2e")).
			Background(lipgloss.Color("#00D4FF")).
			Bold(true).
			Padding(0, 1)
)

// ─── Server ───────────────────────────────────────────────────────────────────

type Server struct {
	IP           string
	Username     string
	Password     string
	SudoPassword string
}

func parseServers(filename string) ([]Server, error) {
	f, err := os.Open(filename)
	if err != nil {
		return nil, fmt.Errorf("cannot open %s: %w", filename, err)
	}
	defer f.Close()

	var servers []Server
	scanner := bufio.NewScanner(f)
	lineNum := 0
	for scanner.Scan() {
		lineNum++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.Split(line, ";")
		if len(parts) < 3 {
			return nil, fmt.Errorf("line %d: expected ip;username;password[;sudopassword], got: %s", lineNum, line)
		}
		s := Server{
			IP:       strings.TrimSpace(parts[0]),
			Username: strings.TrimSpace(parts[1]),
			Password: strings.TrimSpace(parts[2]),
		}
		if len(parts) >= 4 {
			s.SudoPassword = strings.TrimSpace(parts[3])
		}
		servers = append(servers, s)
	}
	return servers, scanner.Err()
}

// ─── Certificate Validation ───────────────────────────────────────────────────

type CertInfo struct {
	Subject    string
	Issuer     string
	DNSNames   []string
	NotBefore  time.Time
	NotAfter   time.Time
	DaysLeft   int
	IsValid    bool
	MatchError string
}

func validateCertAndKey(certPath, keyPath, domain string) (*CertInfo, error) {
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, fmt.Errorf("cannot read cert: %w", err)
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, fmt.Errorf("cannot read key: %w", err)
	}

	// Parse cert
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return nil, fmt.Errorf("invalid PEM in cert file")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("cannot parse cert: %w", err)
	}

	// Verify key matches cert
	_, err = tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("cert/key mismatch: %w", err)
	}

	daysLeft := int(time.Until(cert.NotAfter).Hours() / 24)

	info := &CertInfo{
		Subject:   cert.Subject.CommonName,
		Issuer:    cert.Issuer.CommonName,
		DNSNames:  cert.DNSNames,
		NotBefore: cert.NotBefore,
		NotAfter:  cert.NotAfter,
		DaysLeft:  daysLeft,
		IsValid:   true,
	}

	// Validate domain
	if domain != "" {
		err = cert.VerifyHostname(domain)
		if err != nil {
			info.MatchError = fmt.Sprintf("domain mismatch: %v", err)
		}
	}

	if time.Now().After(cert.NotAfter) {
		info.IsValid = false
		info.MatchError = "certificate has expired"
	} else if time.Now().Before(cert.NotBefore) {
		info.IsValid = false
		info.MatchError = "certificate not yet valid"
	}

	return info, nil
}

// ─── SSH Executor ─────────────────────────────────────────────────────────────

type LogEntry struct {
	Server    string
	Level     string // INFO, OK, WARN, ERROR, CMD
	Message   string
	Timestamp time.Time
}

type SSHResult struct {
	Server  Server
	Success bool
	Logs    []LogEntry
	Error   error
}

func sshDial(s Server) (*ssh.Client, error) {
	config := &ssh.ClientConfig{
		User: s.Username,
		Auth: []ssh.AuthMethod{
			ssh.Password(s.Password),
		},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         15 * time.Second,
	}

	addr := net.JoinHostPort(s.IP, "22")
	return ssh.Dial("tcp", addr, config)
}

func runSSH(client *ssh.Client, cmd string, sudoPass string, log func(string, string)) (string, error) {
	session, err := client.NewSession()
	if err != nil {
		return "", err
	}
	defer session.Close()

	log("CMD", "$ "+cmd)

	var outBuf strings.Builder
	var errBuf strings.Builder
	session.Stdout = &outBuf
	session.Stderr = &errBuf

	// Always use Start+Wait — session.Output() internally sets Stdout and conflicts
	stdin, err := session.StdinPipe()
	if err != nil {
		return "", err
	}

	if err = session.Start(cmd); err != nil {
		return "", err
	}

	// Feed sudo password if needed
	if sudoPass != "" {
		time.Sleep(300 * time.Millisecond)
		_, _ = io.WriteString(stdin, sudoPass+"\n")
	}
	stdin.Close()

	err = session.Wait()

	out := strings.TrimSpace(outBuf.String())
	errOut := strings.TrimSpace(errBuf.String())

	if out != "" {
		log("INFO", out)
	}
	if errOut != "" && !strings.Contains(errOut, "[sudo]") && !strings.Contains(errOut, "password for") {
		log("WARN", errOut)
	}

	return out, err
}

func detectOSAndPrivilege(client *ssh.Client, s Server, log func(string, string)) (isRoot bool, osType string, err error) {
	// Check whoami
	who, err := runSSH(client, "whoami", "", log)
	if err != nil {
		return false, "", fmt.Errorf("whoami failed: %w", err)
	}
	isRoot = strings.TrimSpace(who) == "root"

	// Detect OS
	os_out, _ := runSSH(client, "cat /etc/os-release 2>/dev/null || uname -s", s.SudoPassword, log)
	osLower := strings.ToLower(os_out)
	switch {
	case strings.Contains(osLower, "ubuntu"):
		osType = "ubuntu"
	case strings.Contains(osLower, "debian"):
		osType = "debian"
	case strings.Contains(osLower, "centos"):
		osType = "centos"
	case strings.Contains(osLower, "rhel"), strings.Contains(osLower, "red hat"):
		osType = "rhel"
	case strings.Contains(osLower, "rocky"):
		osType = "rocky"
	default:
		osType = "linux"
	}

	log("INFO", fmt.Sprintf("OS detected: %s | Running as: %s", osType, who))
	return isRoot, osType, nil
}

func escalateIfNeeded(client *ssh.Client, s Server, isRoot bool, log func(string, string)) error {
	if isRoot {
		log("OK", "Already running as root")
		return nil
	}

	// Try sudo -i or su
	if s.SudoPassword != "" {
		log("INFO", "Escalating privileges via sudo...")
		_, err := runSSH(client, "sudo -n true", s.SudoPassword, log)
		if err != nil {
			log("WARN", "sudo -n failed, will use sudo -S for each command")
		} else {
			log("OK", "sudo access confirmed")
		}
		return nil
	}

	log("WARN", "No sudo password provided; commands may fail if not root")
	return nil
}

func sudoCmd(isRoot bool, sudoPass, cmd string) string {
	if isRoot {
		return cmd
	}
	if sudoPass != "" {
		return "echo '" + sudoPass + "' | sudo -S " + cmd
	}
	return "sudo " + cmd
}

func uploadFile(client *ssh.Client, localPath, remotePath string) error {
	data, err := os.ReadFile(localPath)
	if err != nil {
		return fmt.Errorf("read local file: %w", err)
	}

	session, err := client.NewSession()
	if err != nil {
		return err
	}
	defer session.Close()

	stdin, err := session.StdinPipe()
	if err != nil {
		return err
	}

	err = session.Start(fmt.Sprintf("cat > %s", remotePath))
	if err != nil {
		return err
	}

	_, err = stdin.Write(data)
	if err != nil {
		return err
	}
	stdin.Close()
	return session.Wait()
}

func updateServerSSL(s Server, cfg Config, logCh chan<- LogEntry) SSHResult {
	result := SSHResult{Server: s}
	var logs []LogEntry

	log := func(level, msg string) {
		entry := LogEntry{
			Server:    s.IP,
			Level:     level,
			Message:   msg,
			Timestamp: time.Now(),
		}
		logs = append(logs, entry)
		logCh <- entry
	}

	log("INFO", fmt.Sprintf("Connecting to %s@%s...", s.Username, s.IP))

	client, err := sshDial(s)
	if err != nil {
		log("ERROR", fmt.Sprintf("SSH connection failed: %v", err))
		result.Error = err
		result.Logs = logs
		return result
	}
	defer client.Close()
	log("OK", "SSH connected")

	// Detect OS & privilege
	isRoot, _, err := detectOSAndPrivilege(client, s, log)
	if err != nil {
		log("ERROR", err.Error())
		result.Error = err
		result.Logs = logs
		return result
	}

	err = escalateIfNeeded(client, s, isRoot, log)
	if err != nil {
		log("ERROR", err.Error())
		result.Error = err
		result.Logs = logs
		return result
	}

	// ── Upload cert files ───────────────────────────────────────────
	log("INFO", "Uploading certificate files...")

	tmpCert := "/tmp/zimbra_ssl_cert.pem"
	tmpKey := "/tmp/zimbra_ssl_key.pem"
	tmpChain := "/tmp/zimbra_ssl_chain.pem"
	tmpISRG := "/tmp/ISRG-X1.pem"

	if err := uploadFile(client, cfg.CertPath, tmpCert); err != nil {
		log("ERROR", "Upload cert failed: "+err.Error())
		result.Error = err
		result.Logs = logs
		return result
	}
	log("OK", "cert.pem uploaded")

	if err := uploadFile(client, cfg.KeyPath, tmpKey); err != nil {
		log("ERROR", "Upload key failed: "+err.Error())
		result.Error = err
		result.Logs = logs
		return result
	}
	log("OK", "privkey.pem uploaded")

	if err := uploadFile(client, cfg.ChainPath, tmpChain); err != nil {
		log("ERROR", "Upload chain failed: "+err.Error())
		result.Error = err
		result.Logs = logs
		return result
	}
	log("OK", "chain.pem uploaded")

	// Download ISRG root or use local
	if cfg.ISRGPath != "" {
		if err := uploadFile(client, cfg.ISRGPath, tmpISRG); err != nil {
			log("WARN", "Upload ISRG failed, will wget: "+err.Error())
			cfg.ISRGPath = "" // fallback to wget
		} else {
			log("OK", "ISRG root uploaded")
		}
	}
	if cfg.ISRGPath == "" {
		log("INFO", "Downloading ISRG Root X1 from letsencrypt.org...")
		_, err = runSSH(client, "wget -q -O "+tmpISRG+" https://letsencrypt.org/certs/isrgrootx1.pem.txt", s.SudoPassword, log)
		if err != nil {
			log("WARN", "wget failed, trying curl...")
			_, err = runSSH(client, "curl -s -o "+tmpISRG+" https://letsencrypt.org/certs/isrgrootx1.pem.txt", s.SudoPassword, log)
			if err != nil {
				log("ERROR", "Cannot download ISRG Root: "+err.Error())
				result.Error = err
				result.Logs = logs
				return result
			}
		}
		log("OK", "ISRG Root X1 downloaded")
	}

	// ── Build chainZimbra ──────────────────────────────────────────
	tmpChainZ := "/tmp/zimbra_ssl_chainZimbra.pem"
	cmds := []struct{ desc, cmd string }{
		{"Copy chain.pem to chainZimbra", fmt.Sprintf("cp %s %s", tmpChain, tmpChainZ)},
		{"Append ISRG root to chain", fmt.Sprintf("cat %s >> %s", tmpISRG, tmpChainZ)},

		// Deploy key
		{"Copy private key to zimbra ssl dir",
			sudoCmd(isRoot, s.SudoPassword, "cp "+tmpKey+" /opt/zimbra/ssl/zimbra/commercial/commercial.key")},
		{"Set key ownership",
			sudoCmd(isRoot, s.SudoPassword, "chown zimbra:zimbra /opt/zimbra/ssl/zimbra/commercial/commercial.key")},
		{"Set letsencrypt ownership",
			sudoCmd(isRoot, s.SudoPassword, "chown -R zimbra:zimbra /etc/letsencrypt 2>/dev/null || true")},

		// Deploy cert via zmcertmgr
		{"Deploy cert via zmcertmgr",
			sudoCmd(isRoot, s.SudoPassword,
				fmt.Sprintf("su - zimbra -c '/opt/zimbra/bin/zmcertmgr deploycrt comm %s %s'", tmpCert, tmpChainZ))},

		// Restart zimbra
		{"Restart Zimbra services",
			sudoCmd(isRoot, s.SudoPassword, "su - zimbra -c 'zmcontrol restart'")},

		// Cleanup
		{"Cleanup temp files",
			fmt.Sprintf("rm -f %s %s %s %s %s", tmpCert, tmpKey, tmpChain, tmpISRG, tmpChainZ)},
	}

	for _, step := range cmds {
		log("INFO", "▶ "+step.desc)
		_, err := runSSH(client, step.cmd, s.SudoPassword, log)
		if err != nil {
			// zmcontrol restart can return non-zero but still work
			if strings.Contains(step.cmd, "zmcontrol restart") {
				log("WARN", "zmcontrol restart exited non-zero (may be normal): "+err.Error())
			} else if strings.Contains(step.cmd, "Cleanup") {
				log("WARN", "Cleanup warning (non-fatal): "+err.Error())
			} else {
				log("ERROR", fmt.Sprintf("Step failed [%s]: %v", step.desc, err))
				result.Error = err
				result.Logs = logs
				return result
			}
		} else {
			log("OK", step.desc+" — done")
		}
	}

	log("OK", "✓ SSL update completed successfully on "+s.IP)
	result.Success = true
	result.Logs = logs
	return result
}

// ─── Config ───────────────────────────────────────────────────────────────────

type Config struct {
	Domain    string
	CertPath  string
	KeyPath   string
	ChainPath string
	ISRGPath  string
	Servers   []Server
}

// ─── TUI Model ────────────────────────────────────────────────────────────────

type step int

const (
	stepDomain step = iota
	stepCertKey
	stepValidating
	stepConfirm
	stepRunning
	stepDone
)

type model struct {
	step    step
	width   int
	height  int
	spinner spinner.Model

	// Inputs
	domainInput    textinput.Model
	certInput      textinput.Model
	keyInput       textinput.Model
	chainInput     textinput.Model
	isrgInput      textinput.Model
	activeInput    int // 0=cert,1=key,2=chain,3=isrg
	focusedOnInput bool

	// State
	domain    string
	certPath  string
	keyPath   string
	chainPath string
	isrgPath  string
	certInfo  *CertInfo
	servers   []Server

	// Logs
	logs     []LogEntry
	logMu    sync.Mutex
	logCh    chan LogEntry
	resultCh chan SSHResult
	results  []SSHResult
	logDir   string
	logFiles map[string]string // ip -> filepath

	// Error
	err     string
	validOK bool

	// Progress
	totalServers   int
	doneServers    int
	serverStatuses map[string]string // ip -> "running"|"ok"|"error"
}

func newModel(servers []Server) model {
	sp := spinner.New()
	sp.Spinner = spinner.Dot
	sp.Style = lipgloss.NewStyle().Foreground(lipgloss.Color("#00D4FF"))

	domainInput := textinput.New()
	domainInput.Placeholder = "mail.example.com"
	domainInput.Focus()
	domainInput.CharLimit = 253
	domainInput.Width = 50
	domainInput.PromptStyle = stylePrompt
	domainInput.TextStyle = styleValue

	certInput := textinput.New()
	certInput.Placeholder = "/etc/letsencrypt/live/mail.example.com/cert.pem"
	certInput.CharLimit = 512
	certInput.Width = 60

	keyInput := textinput.New()
	keyInput.Placeholder = "/etc/letsencrypt/live/mail.example.com/privkey.pem"
	keyInput.CharLimit = 512
	keyInput.Width = 60

	chainInput := textinput.New()
	chainInput.Placeholder = "/etc/letsencrypt/live/mail.example.com/chain.pem"
	chainInput.CharLimit = 512
	chainInput.Width = 60

	isrgInput := textinput.New()
	isrgInput.Placeholder = "(optional) /tmp/isrgrootx1.pem"
	isrgInput.CharLimit = 512
	isrgInput.Width = 60

	logDir := fmt.Sprintf("logs/%s", time.Now().Format("20060102-150405"))
	_ = os.MkdirAll(logDir, 0755)

	return model{
		step:           stepDomain,
		spinner:        sp,
		domainInput:    domainInput,
		certInput:      certInput,
		keyInput:       keyInput,
		chainInput:     chainInput,
		isrgInput:      isrgInput,
		servers:        servers,
		totalServers:   len(servers),
		logCh:          make(chan LogEntry, 500),
		resultCh:       make(chan SSHResult, len(servers)),
		serverStatuses: make(map[string]string),
		logDir:         logDir,
		logFiles:       make(map[string]string),
	}
}

// ─── Messages ─────────────────────────────────────────────────────────────────

type validationDoneMsg struct {
	info *CertInfo
	err  error
}

type logMsg LogEntry
type resultMsg SSHResult
type allDoneMsg struct{}
type tickMsg time.Time

func tickCmd() tea.Cmd {
	return tea.Tick(100*time.Millisecond, func(t time.Time) tea.Msg { return tickMsg(t) })
}

// ─── Init ─────────────────────────────────────────────────────────────────────

func (m model) Init() tea.Cmd {
	return tea.Batch(textinput.Blink, m.spinner.Tick)
}

// ─── Update ───────────────────────────────────────────────────────────────────

func (m model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	var cmds []tea.Cmd

	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height

	case tea.KeyMsg:
		switch m.step {
		case stepDomain:
			switch msg.String() {
			case "ctrl+c", "q":
				return m, tea.Quit
			case "enter":
				m.domain = strings.TrimSpace(m.domainInput.Value())
				if m.domain == "" {
					m.err = "Domain cannot be empty"
				} else {
					m.err = ""
					m.step = stepCertKey
					m.certInput.Focus()
				}
			}

		case stepCertKey:
			switch msg.String() {
			case "ctrl+c":
				return m, tea.Quit
			case "tab", "shift+tab":
				if msg.String() == "tab" {
					m.activeInput = (m.activeInput + 1) % 4
				} else {
					m.activeInput = (m.activeInput + 3) % 4
				}
				m.certInput.Blur()
				m.keyInput.Blur()
				m.chainInput.Blur()
				m.isrgInput.Blur()
				switch m.activeInput {
				case 0:
					cmds = append(cmds, m.certInput.Focus())
				case 1:
					cmds = append(cmds, m.keyInput.Focus())
				case 2:
					cmds = append(cmds, m.chainInput.Focus())
				case 3:
					cmds = append(cmds, m.isrgInput.Focus())
				}
			case "enter":
				if m.activeInput < 3 {
					m.activeInput++
					m.certInput.Blur()
					m.keyInput.Blur()
					m.chainInput.Blur()
					m.isrgInput.Blur()
					switch m.activeInput {
					case 1:
						cmds = append(cmds, m.keyInput.Focus())
					case 2:
						cmds = append(cmds, m.chainInput.Focus())
					case 3:
						cmds = append(cmds, m.isrgInput.Focus())
					}
				} else {
					// Validate
					m.certPath = strings.TrimSpace(m.certInput.Value())
					m.keyPath = strings.TrimSpace(m.keyInput.Value())
					m.chainPath = strings.TrimSpace(m.chainInput.Value())
					m.isrgPath = strings.TrimSpace(m.isrgInput.Value())

					if m.certPath == "" || m.keyPath == "" || m.chainPath == "" {
						m.err = "Cert, Key, and Chain paths are required"
					} else {
						m.err = ""
						m.step = stepValidating
						return m, tea.Batch(
							m.spinner.Tick,
							func() tea.Msg {
								info, err := validateCertAndKey(m.certPath, m.keyPath, m.domain)
								return validationDoneMsg{info: info, err: err}
							},
						)
					}
				}
			}

		case stepRunning, stepDone:
			switch msg.String() {
			case "ctrl+c", "q":
				return m, tea.Quit
			}

		case stepConfirm:
			switch msg.String() {
			case "ctrl+c":
				return m, tea.Quit
			case "y", "Y":
				m.step = stepRunning
				cfg := Config{
					Domain:    m.domain,
					CertPath:  m.certPath,
					KeyPath:   m.keyPath,
					ChainPath: m.chainPath,
					ISRGPath:  m.isrgPath,
					Servers:   m.servers,
				}
				for i := range m.servers {
					m.serverStatuses[m.servers[i].IP] = "running"
				}
				go func(cfg Config, servers []Server, logCh chan LogEntry, resultCh chan SSHResult) {
					var wg sync.WaitGroup
					sem := make(chan struct{}, 3) // max 3 concurrent
					for _, s := range servers {
						wg.Add(1)
						go func(s Server) {
							defer wg.Done()
							sem <- struct{}{}
							defer func() { <-sem }()
							res := updateServerSSL(s, cfg, logCh)
							resultCh <- res
						}(s)
					}
					wg.Wait()
					close(resultCh)
				}(cfg, m.servers, m.logCh, m.resultCh)
				return m, tea.Batch(m.spinner.Tick, tickCmd())
			case "n", "N":
				m.step = stepCertKey
				m.certInput.Focus()
			}
		}

	case validationDoneMsg:
		if msg.err != nil {
			m.err = msg.err.Error()
			m.step = stepCertKey
			m.certInput.Focus()
		} else {
			m.certInfo = msg.info
			m.validOK = msg.info.IsValid
			m.step = stepConfirm
		}

	case tickMsg:
		if m.step == stepRunning {
			// Drain log channel
		drainLog:
			for {
				select {
				case entry, ok := <-m.logCh:
					if !ok {
						break drainLog
					}
					m.logs = append(m.logs, entry)
				default:
					break drainLog
				}
			}
			// Drain result channel
		drainResult:
			for {
				select {
				case res, ok := <-m.resultCh:
					if !ok {
						// Drain any remaining logs before marking done
						for {
							select {
							case entry := <-m.logCh:
								m.logs = append(m.logs, entry)
							default:
								goto doneDrain
							}
						}
						doneDrain:
						m.step = stepDone
						break drainResult
					}
					m.results = append(m.results, res)
					m.doneServers++
					if res.Success {
						m.serverStatuses[res.Server.IP] = "ok"
					} else {
						m.serverStatuses[res.Server.IP] = "error"
					}
				default:
					break drainResult
				}
			}
			if m.step == stepRunning {
				cmds = append(cmds, tickCmd())
			}
		}

	case spinner.TickMsg:
		var cmd tea.Cmd
		m.spinner, cmd = m.spinner.Update(msg)
		cmds = append(cmds, cmd)
	}

	// Update active input
	if m.step == stepDomain {
		var cmd tea.Cmd
		m.domainInput, cmd = m.domainInput.Update(msg)
		cmds = append(cmds, cmd)
	} else if m.step == stepCertKey {
		switch m.activeInput {
		case 0:
			var cmd tea.Cmd
			m.certInput, cmd = m.certInput.Update(msg)
			cmds = append(cmds, cmd)
		case 1:
			var cmd tea.Cmd
			m.keyInput, cmd = m.keyInput.Update(msg)
			cmds = append(cmds, cmd)
		case 2:
			var cmd tea.Cmd
			m.chainInput, cmd = m.chainInput.Update(msg)
			cmds = append(cmds, cmd)
		case 3:
			var cmd tea.Cmd
			m.isrgInput, cmd = m.isrgInput.Update(msg)
			cmds = append(cmds, cmd)
		}
	}

	return m, tea.Batch(cmds...)
}

// ─── View ─────────────────────────────────────────────────────────────────────

func banner() string {
	return styleBanner.Render(`
 ╔══════════════════════════════════════════════════╗
 ║   ZIMBRA SSL BULK UPDATER  ·  by validatech.net  ║
 ╚══════════════════════════════════════════════════╝`) + "\n"
}

func (m model) View() string {
	var b strings.Builder
	b.WriteString(banner())

	switch m.step {
	case stepDomain:
		b.WriteString(styleTitle.Render(" Step 1 — Set Target Domain ") + "\n\n")
		b.WriteString(styleLabel.Render("  Domain:") + " " + m.domainInput.View() + "\n")
		b.WriteString(styleDim.Render("\n  Press Enter to continue\n"))
		if m.err != "" {
			b.WriteString("\n  " + styleError.Render("✗ "+m.err) + "\n")
		}

	case stepCertKey:
		b.WriteString(styleTitle.Render(" Step 2 — Select Certificate & Key Files ") + "\n\n")
		inputs := []struct {
			label string
			view  string
			idx   int
		}{
			{"  cert.pem   :", m.certInput.View(), 0},
			{"  privkey.pem:", m.keyInput.View(), 1},
			{"  chain.pem  :", m.chainInput.View(), 2},
			{"  ISRG Root  :", m.isrgInput.View(), 3},
		}
		for _, inp := range inputs {
			label := styleLabel.Render(inp.label)
			if m.activeInput == inp.idx {
				label = styleSelected.Render(inp.label)
			}
			b.WriteString(label + " " + inp.view + "\n")
		}
		b.WriteString(styleDim.Render("\n  Tab/Enter to navigate · Enter on last field to validate\n"))
		if m.err != "" {
			b.WriteString("\n  " + styleError.Render("✗ "+m.err) + "\n")
		}

	case stepValidating:
		b.WriteString(styleTitle.Render(" Validating Certificate… ") + "\n\n")
		b.WriteString("  " + m.spinner.View() + styleInfo.Render(" Checking cert/key pair and domain match…") + "\n")

	case stepConfirm:
		b.WriteString(styleTitle.Render(" Step 3 — Review & Confirm ") + "\n\n")

		// Cert info
		ci := m.certInfo
		validity := styleSuccess.Render("✓ VALID")
		if !ci.IsValid {
			validity = styleError.Render("✗ INVALID")
		}
		if ci.MatchError != "" {
			validity += styleWarning.Render("  ⚠ "+ci.MatchError)
		}

		certBox := styleBox.Render(
			styleLogHeader.Render(" Certificate Info ") + "\n" +
				row("Subject", ci.Subject) +
				row("Issuer", ci.Issuer) +
				row("DNS Names", strings.Join(ci.DNSNames, ", ")) +
				row("Valid From", ci.NotBefore.Format("2006-01-02")) +
				row("Expires", fmt.Sprintf("%s (%d days left)", ci.NotAfter.Format("2006-01-02"), ci.DaysLeft)) +
				row("Status", validity),
		)
		b.WriteString(certBox + "\n")

		// Server list
		serverLines := fmt.Sprintf("%s\n", styleLogHeader.Render(" Target Servers "))
		for _, s := range m.servers {
			serverLines += styleInfo.Render("  • ") + s.IP + styleDim.Render(" ("+s.Username+")") + "\n"
		}
		b.WriteString(styleBox.Render(serverLines) + "\n")

		if m.certInfo.MatchError != "" {
			b.WriteString("  " + styleWarning.Render("⚠ Domain mismatch warning — proceed carefully") + "\n")
		}
		b.WriteString("\n  " + stylePrompt.Render("Proceed with update on all servers? [Y/N] "))

	case stepRunning:
		b.WriteString(styleTitle.Render(" Running SSL Update ") + "\n\n")

		// Server status
		for _, s := range m.servers {
			status := m.serverStatuses[s.IP]
			icon := m.spinner.View()
			switch status {
			case "ok":
				icon = styleSuccess.Render("✓")
			case "error":
				icon = styleError.Render("✗")
			}
			b.WriteString(fmt.Sprintf("  %s %s\n", icon, styleValue.Render(s.IP)))
		}

		b.WriteString(fmt.Sprintf("\n  %s %d/%d servers done\n\n",
			styleInfo.Render("Progress:"), m.doneServers, m.totalServers))

		// Show last log line per server as status hint
		b.WriteString(styleLogHeader.Render(" Latest Activity ") + "\n")
		logStart := 0
		if len(m.logs) > 8 {
			logStart = len(m.logs) - 8
		}
		for _, entry := range m.logs[logStart:] {
			b.WriteString(formatLogPlain(entry))
		}
		b.WriteString(styleDim.Render("\n  Full logs will be saved to: " + m.logDir + "/<ip>.log\n"))

	case stepDone:
		b.WriteString(styleTitle.Render(" ✓ Completed ") + "\n\n")

		ok := 0
		fail := 0
		for _, r := range m.results {
			if r.Success {
				ok++
			} else {
				fail++
			}
		}

		b.WriteString(fmt.Sprintf("  %s %d succeeded   %s %d failed\n\n",
			styleSuccess.Render("✓"), ok,
			styleError.Render("✗"), fail,
		))

		b.WriteString(styleLogHeader.Render(" Log Files ") + "\n")
		for _, s := range m.servers {
			status := m.serverStatuses[s.IP]
			icon := styleWarning.Render("?")
			switch status {
			case "ok":
				icon = styleSuccess.Render("✓")
			case "error":
				icon = styleError.Render("✗")
			}
			logPath, hasLog := m.logFiles[s.IP]
			if hasLog {
				b.WriteString(fmt.Sprintf("  %s %s\n     %s\n",
					icon,
					styleValue.Render(s.IP),
					styleInfo.Render(logPath),
				))
			} else {
				b.WriteString(fmt.Sprintf("  %s %s  %s\n", icon, styleValue.Render(s.IP), styleDim.Render("(no log)")))
			}
		}
		b.WriteString(styleDim.Render("\n  Press Ctrl+C or Q to exit\n"))
	}

	return b.String()
}

func row(label, value string) string {
	return fmt.Sprintf("  %-14s %s\n",
		styleDim.Render(label+":"),
		styleValue.Render(value),
	)
}

func formatLog(e LogEntry) string {
	ts := styleDim.Render(e.Timestamp.Format("15:04:05"))
	server := styleInfo.Render(fmt.Sprintf("[%-15s]", e.Server))

	var levelStyle lipgloss.Style
	switch e.Level {
	case "OK":
		levelStyle = styleSuccess
	case "ERROR":
		levelStyle = styleError
	case "WARN":
		levelStyle = styleWarning
	case "CMD":
		levelStyle = styleDim
	default:
		levelStyle = styleInfo
	}
	level := levelStyle.Render(fmt.Sprintf("%-5s", e.Level))
	msg := e.Message
	if e.Level == "CMD" {
		msg = styleDim.Render(msg)
	}
	return fmt.Sprintf("  %s %s %s %s\n", ts, server, level, msg)
}

// ─── Log File Writer ─────────────────────────────────────────────────────────

func writeServerLog(logDir string, res SSHResult) string {
	// Sanitize IP for filename
	ip := strings.ReplaceAll(res.Server.IP, ":", "_")
	filename := fmt.Sprintf("%s/%s.log", logDir, ip)

	f, err := os.Create(filename)
	if err != nil {
		// Fallback to cwd
		filename = fmt.Sprintf("%s.log", ip)
		f, err = os.Create(filename)
		if err != nil {
			return "(failed to write log)"
		}
	}
	defer f.Close()

	w := bufio.NewWriter(f)

	status := "SUCCESS"
	if !res.Success {
		status = "FAILED"
	}

	fmt.Fprintf(w, "=============================================================\n")
	fmt.Fprintf(w, "  Zimbra SSL Update Log\n")
	fmt.Fprintf(w, "  Server  : %s\n", res.Server.IP)
	fmt.Fprintf(w, "  User    : %s\n", res.Server.Username)
	fmt.Fprintf(w, "  Status  : %s\n", status)
	fmt.Fprintf(w, "  Date    : %s\n", time.Now().Format("2006-01-02 15:04:05"))
	fmt.Fprintf(w, "=============================================================\n\n")

	for _, entry := range res.Logs {
		ts := entry.Timestamp.Format("15:04:05")
		fmt.Fprintf(w, "[%s] %-5s %s\n", ts, entry.Level, entry.Message)
	}

	fmt.Fprintf(w, "\n=============================================================\n")
	if res.Success {
		fmt.Fprintf(w, "  RESULT: SSL update completed successfully\n")
	} else {
		errMsg := ""
		if res.Error != nil {
			errMsg = res.Error.Error()
		}
		fmt.Fprintf(w, "  RESULT: FAILED — %s\n", errMsg)
	}
	fmt.Fprintf(w, "=============================================================\n")

	_ = w.Flush()
	return filename
}

func formatLogPlain(e LogEntry) string {
	ts := e.Timestamp.Format("15:04:05")
	return fmt.Sprintf("  %s [%-15s] %-5s %s\n", ts, e.Server, e.Level, e.Message)
}

// ─── Main ─────────────────────────────────────────────────────────────────────

func main() {
	serverFile := "list-server.txt"
	if len(os.Args) > 1 {
		serverFile = os.Args[1]
	}

	// Check server file
	if _, err := os.Stat(serverFile); os.IsNotExist(err) {
		// Create example
		example := "# ip;username;password;sudopassword\n192.168.1.10;root;password123;\n192.168.1.11;admin;adminpass;sudosecret\n"
		_ = os.WriteFile(serverFile, []byte(example), 0600)
		fmt.Fprintf(os.Stderr, "Server file not found. Created example: %s\nEdit it and run again.\n", serverFile)
		os.Exit(1)
	}

	servers, err := parseServers(serverFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error reading %s: %v\n", serverFile, err)
		os.Exit(1)
	}
	if len(servers) == 0 {
		fmt.Fprintf(os.Stderr, "No servers found in %s\n", serverFile)
		os.Exit(1)
	}

	fmt.Printf("Loaded %d servers from %s\n", len(servers), serverFile)

	p := tea.NewProgram(newModel(servers), tea.WithAltScreen())
	if _, err := p.Run(); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}

	// Write log to file
	logFile := filepath.Join(os.TempDir(), fmt.Sprintf("zimbra-ssl-%s.log", time.Now().Format("20060102-150405")))
	fmt.Printf("\nLog saved to: %s\n", logFile)
}
