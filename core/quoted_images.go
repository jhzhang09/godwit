package core

import (
	"bytes"
	"cmp"
	"context"
	"fmt"
	"image"
	"io"
	"os"
	"strings"
	"time"

	"github.com/godwit-email/godwit/core/mail"
	"github.com/godwit-email/godwit/core/store"
	"github.com/godwit-email/godwit/internal/imagefetch"
)

const quoteImageCountMax = 32
const quoteImageBytesMax = 2 << 20
const quoteImagesTotalMax = 10 << 20

// replyImageTimeout bounds waiting on uncached network fetches for optional
// quoted images in a reply, without cancelling the draft or skipping images
// already cached on disk.
var replyImageTimeout = 1500 * time.Millisecond

// copyQuoteImages makes source image references draft-owned before saving the quote.
// The source is looked up again through the same account and access scope as buildDraft.
// Copying is best effort: an image that is missing, invalid, unfetchable or over a
// limit is left out of the quote, so one bad image never stops a reply. Only
// storage errors fail, for NewDraft to roll the draft back.
func (s *Service) copyQuoteImages(ctx context.Context, d Draft, sourceAccount int64) (Draft, error) {
	orig, decInline, err := s.sourceMessage(ctx, sourceAccount, d.SourceMessageID)
	if err != nil {
		return Draft{}, err
	}
	if len(orig.HTML) > 2<<20 {
		return d, nil // too large to project: keep buildDraft's quote, which has no images
	}
	rawDataURLs := map[string]string{}
	htmlForProj := orig.HTML
	if strings.Contains(strings.ToLower(htmlForProj), "data:") {
		nextDataID := 0
		htmlForProj = mail.ReplaceImages(htmlForProj, func(src string) string {
			trimmed := strings.TrimSpace(src)
			if strings.HasPrefix(strings.ToLower(trimmed), "data:") {
				key := fmt.Sprintf("__godwit_quote_data_%d__", nextDataID)
				nextDataID++
				rawDataURLs[key] = trimmed
				return "cid:" + key
			}
			return src
		})
	}
	candidates := map[string]bool{}
	for _, id := range mail.CIDs(htmlForProj) {
		if id != "" {
			candidates[id] = true
		}
	}
	if len(candidates) == 0 {
		return d, nil
	}
	// The compose projection excludes references in scripts and disallowed elements.
	projected := mail.ProjectQuoteImages(htmlForProj, candidates)
	ids := mail.CIDs(projected)
	if len(ids) == 0 {
		return d, nil
	}
	decSources := map[string]DecryptedInlineImage{}
	for _, img := range decInline {
		id := strings.TrimSpace(strings.Trim(strings.TrimSpace(img.ContentID), "<>"))
		if id != "" && len(img.Data) > 0 {
			if _, exists := decSources[id]; !exists {
				decSources[id] = img
			}
		}
	}
	rows, err := s.db.Query(ctx, `SELECT id, content_id, size FROM attachments WHERE message_id = ? AND inline = 1 ORDER BY id`, d.SourceMessageID)
	if err != nil {
		return Draft{}, err
	}
	type source struct{ id, size int64 }
	sources := map[string]source{}
	ambiguous := map[string]bool{}
	for _, r := range rows.Values {
		id := strings.TrimSpace(strings.Trim(strings.TrimSpace(store.Str(r[1])), "<>"))
		if _, exists := sources[id]; exists {
			ambiguous[id] = true
		}
		sources[id] = source{store.Int(r[0]), store.Int(r[2])}
	}
	// The mcp role may reply but not download attachments (rpc/roles.go): for
	// it, only images already on this device are copied.
	srcRole, _ := ctx.Value(externalSourceKey{}).(string)
	cacheOnly := srcRole == AuditMCP && uiSessionFromContext(ctx) == nil
	// A sync may hold the account lock for minutes. Bound the total wait
	// for optional uncached reply images without cancelling the draft itself
	// or dropping images that are already cached on disk.
	fetchCtx := ctx
	if !cacheOnly && (d.Mode == "reply" || d.Mode == "reply_all") {
		var cancel context.CancelFunc
		fetchCtx, cancel = context.WithTimeout(ctx, replyImageTimeout)
		defer cancel()
	}
	fetcher := s.newAttachmentFetcher(fetchCtx)
	defer fetcher.close()
	fetcher.cacheOnly = cacheOnly
	// Once fetchCtx expires, still check and copy locally cached images on the
	// parent context without waiting on the account lock or touching the network.
	var cached *attachmentFetcher
	getCached := func(attID int64) (string, AttachmentInfo, error) {
		if cached == nil {
			cached = s.newAttachmentFetcher(ctx)
			cached.cacheOnly = true
		}
		return cached.get(attID)
	}
	defer func() {
		if cached != nil {
			cached.close()
		}
	}()
	remap := map[string]string{}
	tried := map[string]bool{}
	budget := imagefetch.NewBudget()
	total := 0
	for _, id := range ids {
		if tried[id] {
			continue
		}
		if len(tried) == quoteImageCountMax {
			break // the rest of the images stay out of the quote
		}
		tried[id] = true
		if err := ctx.Err(); err != nil {
			return Draft{}, err
		}
		var data []byte
		var filename string
		switch {
		case rawDataURLs[id] != "":
			raw, derr := imagefetch.DataURL(rawDataURLs[id])
			if derr != nil || len(raw) == 0 || len(raw) > quoteImageBytesMax {
				continue
			}
			data = raw
		case len(decSources[id].Data) > 0:
			if len(decSources[id].Data) > quoteImageBytesMax {
				continue
			}
			data = decSources[id].Data
		default:
			src, ok := sources[id]
			if !ok || ambiguous[id] || src.size > quoteImageBytesMax {
				continue
			}
			var path string
			var info AttachmentInfo
			var ferr error
			if fetchCtx.Err() != nil {
				path, info, ferr = getCached(src.id)
			} else {
				path, info, ferr = fetcher.get(src.id)
				if ferr != nil && fetchCtx.Err() != nil && ctx.Err() == nil {
					path, info, ferr = getCached(src.id)
				}
			}
			if ferr != nil {
				if cerr := ctx.Err(); cerr != nil {
					return Draft{}, cerr
				}
				continue // offline, not on the server yet, or gone
			}
			var okRead bool
			data, okRead = readQuoteImage(path)
			if !okRead {
				continue
			}
			filename = info.Filename
		}
		if total+len(data) > quoteImagesTotalMax {
			break // over the total: keep what is copied, leave the rest out
		}
		format, pixels, err := imagefetch.Config(data)
		if err == nil && format == "gif" {
			pixels, err = imagefetch.GIFPixels(data)
		}
		if err != nil || budget.TakeInline(int64(len(data)), pixels) != nil {
			continue
		}
		if format != "gif" {
			if _, _, err := image.Decode(bytes.NewReader(data)); err != nil {
				continue
			}
		}
		ct, clean, cid, err := inlineImage(data)
		if err != nil {
			continue
		}
		if filename == "" {
			filename = "image." + format
		}
		if _, _, err = s.addAttachment(ctx, d.ID, -1, filename, ct, cid, clean); err != nil {
			return Draft{}, err
		}
		total += len(data)
		remap[id] = cid
	}
	orig.HTML = mail.ReplaceImages(projected, func(src string) string {
		if len(src) >= 4 && strings.EqualFold(src[:4], "cid:") {
			id := strings.TrimSpace(strings.Trim(strings.TrimSpace(src[4:]), "<>"))
			if cid := remap[id]; cid != "" {
				return "cid:" + cid
			}
		}
		return ""
	})
	keep := map[string]bool{}
	for _, cid := range remap {
		keep[cid] = true
	}
	st, err := s.loadSettings(ctx)
	if err != nil {
		return Draft{}, err
	}
	lang := cmp.Or(st.ReadingLanguage, st.UILanguage, s.opts.SystemLanguage)
	quoteInner := defuseRefs(mail.QuoteHTMLInStyleWithCIDs(orig, lang, st.QuoteStyle, keep))
	quote := `<blockquote data-godwit="quote" style="margin:0;padding:0;border:0">` + quoteInner + `</blockquote>`
	if st.QuoteStyle == QuoteStyleOutlook {
		quote = `<div data-godwit="quote">` + quoteInner + `</div>`
	}
	d, err = s.GetDraft(ctx, d.ID)
	if err != nil {
		return Draft{}, err
	}
	ed, _, sig := mail.SplitDraft(d.HTML)
	d.HTML = mail.JoinDraft(ed, quote, sig)
	return s.saveDraft(ctx, d)
}

// readQuoteImage reads a cached source image, false when unreadable or over quoteImageBytesMax.
func readQuoteImage(path string) ([]byte, bool) {
	f, err := os.Open(path)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, quoteImageBytesMax+1))
	return data, err == nil && len(data) <= quoteImageBytesMax
}
