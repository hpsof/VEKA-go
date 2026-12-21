package main

import (
	"encoding/hex"
	"fmt"
	"os"
	"regexp"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"github.com/ebfe/scard"
)

var wunschStandard = "" // Leser (Teil des Namens), per -X überschreibbar

// --- Einstellungen ---------------------------------------------
const (
	warten         = 800 * time.Millisecond // Wartezeit vor jedem Versuch
	versuche       = 5
	danach         = 0 // 0 = nichts, 0x09 = Tab, 0x0D = Enter
)
// ----------------------------------------------------------------

// ---------- Tastatur (Windows SendInput) ----------
var procSendInput = syscall.NewLazyDLL("user32.dll").NewProc("SendInput")

const (
	inputKeyboard    = 1
	keyeventfKeyUp   = 0x0002
	keyeventfUnicode = 0x0004
)

type keybdInput struct {
	wVk         uint16
	wScan       uint16
	dwFlags     uint32
	time        uint32
	dwExtraInfo uintptr
}

type input struct {
	typ uint32
	ki  keybdInput
	_   uint64 // Auffüllen auf Grösse von INPUT (64 Bit)
}

func tippen(text string) {
	var in []input
	for _, r := range text {
		in = append(in,
			input{typ: inputKeyboard, ki: keybdInput{wScan: uint16(r), dwFlags: keyeventfUnicode}},
			input{typ: inputKeyboard, ki: keybdInput{wScan: uint16(r), dwFlags: keyeventfUnicode | keyeventfKeyUp}},
		)
	}
	if danach != 0 {
		in = append(in,
			input{typ: inputKeyboard, ki: keybdInput{wVk: danach}},
			input{typ: inputKeyboard, ki: keybdInput{wVk: danach, dwFlags: keyeventfKeyUp}},
		)
	}
	procSendInput.Call(uintptr(len(in)), uintptr(unsafe.Pointer(&in[0])), unsafe.Sizeof(in[0]))
}

// ---------- Karte lesen ----------
func tx(card *scard.Card, apdu []byte) ([]byte, byte, byte, error) {
	resp, err := card.Transmit(apdu)
	if err != nil {
		return nil, 0, 0, err
	}
	if len(resp) < 2 {
		return nil, 0, 0, fmt.Errorf("Antwort zu kurz")
	}
	data, sw1, sw2 := resp[:len(resp)-2], resp[len(resp)-2], resp[len(resp)-1]
	if sw1 == 0x61 { // weitere Daten abholen
		return tx(card, []byte{0x00, 0xC0, 0x00, 0x00, sw2})
	}
	return data, sw1, sw2, nil
}

func selectFile(card *scard.Card, fid ...byte) bool {
	for _, p := range [][2]byte{{0x08, 0x0C}, {0x02, 0x0C}, {0x00, 0x0C}, {0x00, 0x00}} {
		apdu := append([]byte{0x00, 0xA4, p[0], p[1], 0x02}, fid...)
		if _, sw1, _, err := tx(card, apdu); err == nil && sw1 == 0x90 {
			return true
		}
	}
	return false
}

func readBinary(card *scard.Card) ([]byte, byte, byte, error) {
	data, sw1, sw2, err := tx(card, []byte{0x00, 0xB0, 0x00, 0x00, 0x00})
	if err != nil {
		return nil, 0, 0, err
	}
	switch sw1 {
	case 0x6C:
		return tx(card, []byte{0x00, 0xB0, 0x00, 0x00, sw2})
	case 0x67:
		return tx(card, []byte{0x00, 0xB0, 0x00, 0x00, 0xFF})
	}
	return data, sw1, sw2, nil
}

func parseTLV(b []byte, out map[byte][]byte) {
	i := 0
	for i+1 < len(b) {
		tag := b[i]
		if tag == 0x00 || tag == 0xFF {
			return
		}
		i++
		ln := int(b[i])
		i++
		if ln == 0x81 && i < len(b) {
			ln = int(b[i])
			i++
		}
		end := i + ln
		if end > len(b) {
			end = len(b)
		}
		val := b[i:end]
		i = end
		if tag == 0x65 {
			parseTLV(val, out)
		} else {
			out[tag] = val
		}
	}
}

var (
	re20     = regexp.MustCompile(`\d{20}`)
	nonDigit = regexp.MustCompile(`\D`)
)

func vekaLesen(card *scard.Card) (string, error) {
	if !selectFile(card, 0x2F, 0x07) {
		return "", fmt.Errorf("Datei 2F07 nicht gefunden")
	}
	data, sw1, sw2, err := readBinary(card)
	if err != nil {
		return "", err
	}
	tlv := map[byte][]byte{}
	parseTLV(data, tlv)

	// 1. Tag 0x93 = Kartennummer
	if v, ok := tlv[0x93]; ok {
		if nr := nonDigit.ReplaceAllString(string(v), ""); len(nr) >= 10 {
			return nr, nil
		}
	}
	// 2. Irgendeine 20-stellige Zahl (Text oder BCD)
	for _, quelle := range []string{string(data), strings.ToUpper(hex.EncodeToString(data))} {
		if m := re20.FindString(quelle); m != "" {
			return m, nil
		}
	}
	return "", fmt.Errorf("keine Nummer (SW %02X%02X, %d Bytes)", sw1, sw2, len(data))
}

func lesenMitVersuchen(ctx *scard.Context, reader string) string {
	for v := 1; v <= versuche; v++ {
		time.Sleep(warten)
		card, err := ctx.Connect(reader, scard.ShareShared, scard.ProtocolAny)
		if err != nil {
			fmt.Printf("  Versuch %d: %v\n", v, err)
			continue
		}
		nr, err := vekaLesen(card)
		card.Disconnect(scard.LeaveCard)
		if err == nil {
			return nr
		}
		fmt.Printf("  Versuch %d: %v\n", v, err)
	}
	return ""
}

// ---------- Leser überwachen (alle passenden) ----------
func findeLeser(ctx *scard.Context, wunsch string) ([]string, error) {
	alle, err := ctx.ListReaders()
	if err != nil {
		return nil, err
	}
	var treffer []string
	for _, l := range alle {
		if strings.Contains(strings.ToLower(l), strings.ToLower(wunsch)) {
			treffer = append(treffer, l)
		}
	}
	if len(treffer) == 0 {
		return nil, fmt.Errorf("kein Leser mit '%s' gefunden", wunsch)
	}
	return treffer, nil
}

func gleich(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func ueberwachen(ctx *scard.Context, wunsch string, leser []string) error {
	rs := make([]scard.ReaderState, len(leser))
	for i, l := range leser {
		rs[i] = scard.ReaderState{Reader: l, CurrentState: scard.StateUnaware}
	}
	if err := ctx.GetStatusChange(rs, 0); err != nil && err != scard.ErrTimeout {
		return err
	}
	// Karten, die beim Start schon stecken, werden ignoriert
	steckt := make([]bool, len(rs))
	for i := range rs {
		steckt[i] = rs[i].EventState&scard.StatePresent != 0
		rs[i].CurrentState = rs[i].EventState &^ scard.StateChanged
	}

	for {
		err := ctx.GetStatusChange(rs, 2*time.Second)
		if err == scard.ErrTimeout {
			// Leser angesteckt oder abgezogen? -> neu starten
			if neu, e := findeLeser(ctx, wunsch); e != nil || !gleich(neu, leser) {
				return fmt.Errorf("Leserliste geändert")
			}
			continue
		}
		if err != nil {
			return err
		}
		for i := range rs {
			ev := rs[i].EventState
			if ev&(scard.StateUnknown|scard.StateUnavailable) != 0 {
				return fmt.Errorf("Leser '%s' nicht mehr verfügbar", leser[i])
			}
			jetzt := ev&scard.StatePresent != 0
			if jetzt && !steckt[i] {
				if nr := lesenMitVersuchen(ctx, leser[i]); nr != "" {
					fmt.Printf("VeKa-Nr. (%s): %s\n", leser[i], nr)
					time.Sleep(300 * time.Millisecond)
					tippen(nr)
				} else {
					fmt.Println("Keine VeKa-Nr. gefunden in", leser[i])
				}
			}
			steckt[i] = jetzt
			rs[i].CurrentState = ev &^ scard.StateChanged
		}
	}
}

// ---------- Hauptprogramm ----------
func main() {
	wunsch := wunschStandard
	if len(os.Args) > 1 {
		wunsch = os.Args[1]
	}
	for {
		ctx, err := scard.EstablishContext()
		if err != nil {
			fmt.Println("Smartcard-Dienst nicht bereit:", err)
			time.Sleep(3 * time.Second)
			continue
		}
		leser, err := findeLeser(ctx, wunsch)
		if err != nil {
			fmt.Println(err, "- neuer Versuch in 3 s ...")
			ctx.Release()
			time.Sleep(3 * time.Second)
			continue
		}
		fmt.Println("Überwache Leser (Ctrl+C zum Beenden):")
		for _, l := range leser {
			fmt.Println("  -", l)
		}
		if err := ueberwachen(ctx, wunsch, leser); err != nil {
			fmt.Println("Neustart:", err)
		}
		ctx.Release()
		time.Sleep(time.Second)
	}
}
