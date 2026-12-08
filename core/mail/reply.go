package mail

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"html"
	"net/mail"
	"strings"

	"github.com/godwit-email/godwit/internal/i18n"
	"github.com/godwit-email/godwit/internal/imagefetch"
)

// AddrKey is the lowercased bare address of an address string ("Bob <b@x>" → "b@x").
func AddrKey(s string) string {
	if a, err := mail.ParseAddress(s); err == nil {
		return strings.ToLower(a.Address)
	}
	return strings.ToLower(strings.TrimSpace(s))
}

// ReplyRecipients picks reply targets: Reply-To if set, else From. With all,
// the original To/Cc are added to cc. self, the user's other addresses
// (more: the account's 发件身份) and duplicates are dropped.
// A reply to the user's own mail (From is one of them, no other Reply-To)
// follows up with its recipients instead: the original To, plus Cc with all.
func ReplyRecipients(orig *Parsed, self string, all bool, more ...string) (to, cc []string) {
	selves := append([]string{self}, more...)
	seen := map[string]bool{}
	for _, a := range selves {
		seen[AddrKey(a)] = true
	}
	add := func(dst *[]string, in ...string) {
		for _, s := range in {
			if s = strings.TrimSpace(s); s != "" && !seen[AddrKey(s)] {
				seen[AddrKey(s)] = true
				*dst = append(*dst, s)
			}
		}
	}
	if FromSelf(orig.From, orig.ReplyTo, selves...) {
		add(&to, orig.To...)
		if all {
			add(&cc, orig.Cc...)
		}
		return
	}
	if orig.ReplyTo != "" {
		add(&to, orig.ReplyTo)
	} else {
		add(&to, orig.From)
	}
	if all {
		add(&cc, orig.To...)
		add(&cc, orig.Cc...)
	}
	return
}

// FromSelf reports whether a mail from from (with Reply-To replyTo, "" for
// none) is the user's own at one of the addresses self: a reply to it goes
// to its recipients.
func FromSelf(from, replyTo string, self ...string) bool {
	keys := map[string]bool{}
	for _, s := range self {
		if k := AddrKey(s); k != "" {
			keys[k] = true
		}
	}
	return keys[AddrKey(from)] && (replyTo == "" || keys[AddrKey(replyTo)])
}

// ListRewrote reports whether a list (List-ID listID) sent a mail whose
// Reply-To replyTo is someone else's, the real sender (Google Groups
// rewriting From for DMARC): it has a List-ID, and the Reply-To is not the
// list's own address, as a list that answers to itself (Mailman's
// reply_goes_to_list) sets on the poster's own mail. A list's address
// local@domain has the List-ID local.domain.
func ListRewrote(replyTo, listID string) bool {
	id := strings.ToLower(strings.TrimSpace(listID))
	if i := strings.LastIndexByte(id, '<'); i >= 0 {
		id = strings.TrimSuffix(id[i+1:], ">")
	}
	if id = strings.TrimSpace(id); id == "" {
		return false
	}
	local, domain, ok := strings.Cut(AddrKey(replyTo), "@")
	return !ok || local+"."+domain != id
}

// quoteBlockquoteStyle gives generated reply/forward blockquotes a standard 2 px
// left rail and spacing in external clients and uncollapsed readers.
const quoteBlockquoteStyle = "margin: 8px 0; padding-left: 12px; border-left: 2px solid rgba(127, 127, 127, 0.28)"

// Quote formatting styles matching core.Settings.QuoteStyle.
const (
	QuoteStyleIndented = "indented"
	QuoteStyleOutlook  = "outlook"
)

// QuoteHTML returns the "on {date}, {from} wrote:" line plus the original in a blockquote.
func QuoteHTML(orig *Parsed) string { return QuoteHTMLIn(orig, "") }

// QuoteHTMLIn formats QuoteHTML with the attribution line in lang ("" or zh-Hans defaults to Simplified Chinese).
func QuoteHTMLIn(orig *Parsed, lang string) string {
	return QuoteHTMLInStyleWithCIDs(orig, lang, QuoteStyleIndented, nil)
}

// QuoteHTMLInStyle formats QuoteHTML in lang using style (QuoteStyleIndented or QuoteStyleOutlook).
func QuoteHTMLInStyle(orig *Parsed, lang, style string) string {
	return QuoteHTMLInStyleWithCIDs(orig, lang, style, nil)
}

// QuoteHTMLInWithCIDs keeps only the explicitly supplied, draft-owned images.
func QuoteHTMLInWithCIDs(orig *Parsed, lang string, cids map[string]bool) string {
	return QuoteHTMLInStyleWithCIDs(orig, lang, QuoteStyleIndented, cids)
}

// QuoteHTMLInStyleWithCIDs formats QuoteHTML in lang using style, keeping only
// the explicitly supplied, draft-owned images.
func QuoteHTMLInStyleWithCIDs(orig *Parsed, lang, style string, cids map[string]bool) string {
	body := StripMarkers(SanitizeDraft(InlineStyles(orig.HTML), cids)) // the quoted mail's own markers are content
	if orig.HTML == "" {
		body = strings.ReplaceAll(html.EscapeString(strings.ReplaceAll(orig.Text, "\r\n", "\n")), "\n", "<br>")
	}
	return formatQuoteHTML(orig, lang, style, body)
}

// QuoteHTMLWith formats the reply/forward quote with attribution in lang,
// inlining safe <style> rules and extracting valid cid: (from inline) and
// data:image/... images as content-addressed quote-<hash>@godwit attachments.
func QuoteHTMLWith(orig *Parsed, lang string, inline map[string]Attachment) (string, []Attachment) {
	return QuoteHTMLWithStyle(orig, lang, QuoteStyleIndented, inline)
}

// QuoteHTMLWithStyle formats QuoteHTMLWith in lang using style (QuoteStyleIndented or QuoteStyleOutlook).
func QuoteHTMLWithStyle(orig *Parsed, lang, style string, inline map[string]Attachment) (string, []Attachment) {
	var body string
	var images []Attachment
	if orig.HTML == "" {
		body = strings.ReplaceAll(html.EscapeString(strings.ReplaceAll(orig.Text, "\r\n", "\n")), "\n", "<br>")
	} else {
		body, images = PrepareQuoteHTML(orig.HTML, inline)
	}
	return formatQuoteHTML(orig, lang, style, body), images
}

func formatQuoteHTML(orig *Parsed, lang, style, body string) string {
	if style == QuoteStyleOutlook {
		return formatOutlookQuoteHTML(orig, lang, body)
	}
	date, from := i18n.FullDateIn(orig.Date, cmp.Or(lang, "zh-Hans"))+orig.Date.Format(" 15:04"), formatAddressHTML(orig.From)
	return "<p>" + quoteLead(lang, date, from) + `</p><blockquote style="` + quoteBlockquoteStyle + `">` + body + "</blockquote>"
}

func formatOutlookQuoteHTML(orig *Parsed, lang, body string) string {
	fromLbl, sentLbl, toLbl, ccLbl, subjLbl := outlookLabels(lang)
	var lines []string
	addHTML := func(lbl, val string) {
		if val = strings.TrimSpace(val); val != "" {
			lines = append(lines, "<b>"+lbl+":</b> "+val)
		}
	}
	addText := func(lbl, val string) {
		if val = strings.TrimSpace(val); val != "" {
			lines = append(lines, "<b>"+lbl+":</b> "+html.EscapeString(val))
		}
	}
	addHTML(fromLbl, formatAddressHTML(orig.From))
	if !orig.Date.IsZero() {
		addText(sentLbl, i18n.FullDateIn(orig.Date, cmp.Or(lang, "zh-Hans"))+orig.Date.Format(" 15:04"))
	}
	addHTML(toLbl, formatAddressListHTML(orig.To, "; "))
	addHTML(ccLbl, formatAddressListHTML(orig.Cc, "; "))
	addText(subjLbl, orig.Subject)
	return `<div style="border-top: 1.0pt solid #e1e1e1; padding-top: 8px; margin-top: 12px"><p style="margin: 0">` +
		strings.Join(lines, "<br>") +
		`</p></div><div style="margin-top: 12px">` + body + "</div>"
}

func formatAddressListHTML(items []string, sep string) string {
	var out []string
	for _, item := range items {
		if formatted := formatAddressHTML(item); formatted != "" {
			out = append(out, formatted)
		}
	}
	return strings.Join(out, sep)
}

func formatAddressHTML(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	name, addr := splitDisplayAddress(s)
	if addr == "" {
		return html.EscapeString(s)
	}
	escAddr := html.EscapeString(addr)
	link := `<a href="mailto:` + escAddr + `">` + escAddr + `</a>`
	if name == "" {
		return link
	}
	return html.EscapeString(name) + " &lt;" + link + "&gt;"
}

func splitDisplayAddress(s string) (name, addr string) {
	if a, err := mail.ParseAddress(s); err == nil && safeMailtoAddr(a.Address) {
		return strings.TrimSpace(a.Name), strings.TrimSpace(a.Address)
	}
	if i := strings.LastIndex(s, "<"); i >= 0 && strings.HasSuffix(s, ">") {
		inner := strings.TrimSpace(s[i+1 : len(s)-1])
		if a, err := mail.ParseAddress(inner); err == nil && safeMailtoAddr(a.Address) {
			n := strings.TrimSpace(s[:i])
			if len(n) >= 2 && strings.HasPrefix(n, `"`) && strings.HasSuffix(n, `"`) {
				n = strings.TrimSpace(n[1 : len(n)-1])
			}
			return n, strings.TrimSpace(a.Address)
		}
	}
	return "", ""
}

func safeMailtoAddr(addr string) bool {
	return addr != "" &&
		strings.Contains(addr, "@") &&
		!strings.ContainsAny(addr, "?#\"'<> \t\r\n") &&
		openable("mailto:"+addr)
}

func outlookLabels(lang string) (from, sent, to, cc, subject string) {
	t := strings.ToLower(strings.TrimSpace(lang))
	if strings.HasPrefix(t, "zh-tw") || strings.HasPrefix(t, "zh-hant") || strings.HasPrefix(t, "zh-hk") || strings.HasPrefix(t, "zh-mo") {
		return "寄件者", "傳送時間", "收件者", "副本", "主旨"
	}
	base, _, _ := strings.Cut(t, "-")
	switch base {
	case "", "zh":
		return "发件人", "发送时间", "收件人", "抄送", "主题"
	case "ja":
		return "差出人", "送信日時", "宛先", "CC", "件名"
	case "ko":
		return "보낸 사람", "보낸 날짜", "받는 사람", "참조", "제목"
	case "de":
		return "Von", "Gesendet", "An", "Cc", "Betreff"
	case "fr":
		return "De", "Envoyé", "À", "Cc", "Objet"
	case "es":
		return "De", "Enviado", "Para", "CC", "Asunto"
	case "pt":
		return "De", "Enviada em", "Para", "Cc", "Assunto"
	case "it":
		return "Da", "Inviato", "A", "Cc", "Oggetto"
	case "ru":
		return "От", "Отправлено", "Кому", "Копия", "Тема"
	case "nl":
		return "Van", "Verzonden", "Aan", "CC", "Onderwerp"
	case "pl":
		return "Od", "Wysłano", "Do", "DW", "Temat"
	case "tr":
		return "Kimden", "Gönderildi", "Kime", "Bilgi", "Konu"
	case "vi":
		return "Từ", "Đã gửi", "Đến", "Cc", "Chủ đề"
	default:
		return "From", "Sent", "To", "Cc", "Subject"
	}
}

// PrepareQuoteHTML inlines safe <style> rules in htmlBody, converts valid cid:
// (resolved against inline) and data:image/... images into deduplicated
// content-addressed quote-<hash>@godwit inline attachments, and returns the
// sanitized compose-safe HTML body (without draft markers) and those images.
func PrepareQuoteHTML(htmlBody string, inline map[string]Attachment) (string, []Attachment) {
	if htmlBody == "" {
		return "", nil
	}
	lookup := make(map[string]Attachment, len(inline))
	lowerLookup := make(map[string]Attachment, len(inline))
	for k, a := range inline {
		cid := cleanID(k)
		if cid == "" {
			continue
		}
		if _, ok := lookup[cid]; !ok {
			lookup[cid] = a
		}
		lk := strings.ToLower(cid)
		if _, ok := lowerLookup[lk]; !ok {
			lowerLookup[lk] = a
		}
	}

	inlined := InlineQuoteCSS(htmlBody)
	budget := imagefetch.NewBudget()
	keepCIDs := make(map[string]bool)
	byCID := make(map[string]Attachment)
	var order []string

	addImage := func(data []byte) string {
		if len(data) == 0 || len(data) > imagefetch.MaxImageBytes {
			return ""
		}
		format, px, err := imagefetch.Config(data)
		if err != nil {
			return ""
		}
		sum := sha256.Sum256(data)
		qcid := "quote-" + hex.EncodeToString(sum[:16]) + "@godwit"
		if _, ok := byCID[qcid]; ok {
			return "cid:" + qcid
		}
		if err := budget.TakeInline(int64(len(data)), px); err != nil {
			return ""
		}
		byCID[qcid] = Attachment{
			ContentID:   qcid,
			ContentType: "image/" + format,
			Data:        data,
			Size:        len(data),
			Inline:      true,
		}
		keepCIDs[qcid] = true
		order = append(order, qcid)
		return "cid:" + qcid
	}

	rewritten := ReplaceImages(inlined, func(src string) string {
		s := strings.TrimSpace(src)
		lower := strings.ToLower(s)
		switch {
		case strings.HasPrefix(lower, "cid:"):
			key := cleanID(s[4:])
			if key == "" {
				return ""
			}
			if a, ok := lookup[key]; ok {
				return addImage(a.Data)
			}
			if a, ok := lowerLookup[strings.ToLower(key)]; ok {
				return addImage(a.Data)
			}
			return ""
		case strings.HasPrefix(lower, "data:"):
			data, err := imagefetch.DataURL(s)
			if err != nil {
				return ""
			}
			return addImage(data)
		default:
			return src
		}
	})

	body := StripMarkers(SanitizeDraft(rewritten, keepCIDs))
	if len(order) == 0 {
		return body, nil
	}
	used := make(map[string]bool)
	for _, cid := range CIDs(body) {
		used[cid] = true
	}
	var images []Attachment
	for _, cid := range order {
		if used[cid] {
			images = append(images, byCID[cid])
		}
	}
	return body, images
}

func quoteLead(lang, date, from string) string {
	t := strings.ToLower(strings.TrimSpace(lang))
	if strings.HasPrefix(t, "zh-tw") || strings.HasPrefix(t, "zh-hant") || strings.HasPrefix(t, "zh-hk") || strings.HasPrefix(t, "zh-mo") {
		return fmt.Sprintf("於 %s，%s 寫道：", date, from)
	}
	base, _, _ := strings.Cut(t, "-")
	switch base {
	case "", "zh":
		return fmt.Sprintf("于 %s，%s 写道：", date, from)
	case "ja":
		return fmt.Sprintf("%s、%s さんは書きました：", date, from)
	case "ko":
		return fmt.Sprintf("%s에 %s 님이 작성:", date, from)
	case "de":
		return fmt.Sprintf("Am %s schrieb %s:", date, from)
	case "fr":
		return fmt.Sprintf("Le %s, %s a écrit :", date, from)
	case "es":
		return fmt.Sprintf("El %s, %s escribió:", date, from)
	case "pt":
		return fmt.Sprintf("Em %s, %s escreveu:", date, from)
	case "it":
		return fmt.Sprintf("Il %s, %s ha scritto:", date, from)
	case "ru":
		return fmt.Sprintf("%s, %s пишет:", date, from)
	case "nl":
		return fmt.Sprintf("Op %s schreef %s:", date, from)
	case "pl":
		return fmt.Sprintf("%s, %s napisał(a):", date, from)
	case "tr":
		return fmt.Sprintf("%s tarihinde %s yazdı:", date, from)
	case "vi":
		return fmt.Sprintf("Vào %s, %s đã viết:", date, from)
	default:
		return fmt.Sprintf("On %s, %s wrote:", date, from)
	}
}

func hasPrefix(s string, prefixes ...string) bool {
	l := strings.ToLower(strings.TrimSpace(s))
	for _, p := range prefixes {
		if strings.HasPrefix(l, p+":") || strings.HasPrefix(l, p+"：") {
			return true
		}
	}
	return false
}

func ReplySubject(s string) string {
	if hasPrefix(s, "re", "aw", "res", "antw", "ynt", "odp", "回复", "答复", "回覆", "답장") {
		return s
	}
	return "Re: " + s
}

func ForwardSubject(s string) string {
	if IsForwardSubject(s) {
		return s
	}
	return "Fwd: " + s
}

// IsForwardSubject reports whether s starts with a forward prefix, as every
// subject from ForwardSubject does.
func IsForwardSubject(s string) bool {
	return hasPrefix(s, "fwd", "fw", "wg", "tr", "rv", "enc", "dr", "ilt", "pd", "转发", "轉寄", "轉發", "전달")
}
