package app

import (
	"cmp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
	"github.com/godwit-email/godwit/core"
	"github.com/godwit-email/godwit/internal/i18n"
	"github.com/godwit-email/godwit/internal/icons"
	"github.com/godwit-email/godwit/internal/kit"
	"github.com/godwit-email/godwit/internal/live"
	"github.com/godwit-email/godwit/internal/smime"
	"github.com/godwit-email/godwit/internal/theme"
)

type smimeCertView struct {
	smime.CertDetails
	Chain       []smime.CertChainNode
	SourceLabel string
	Verified    bool
	Trusted     bool
	StatusError string
	SigningTime time.Time
}

type smimeEncryptView struct {
	Subject           string
	HasSignature      bool
	ContentCipher     string
	KeyEncryptionAlgo string
	RecipientCount    int
	AttachmentCount   int
	Hardware          bool
	DecryptCert       *smime.CertDetails
}

type smimeSigView struct {
	Subject       string
	Verified      bool
	Signer        string
	StatusError   string
	Format        string
	DigestAlgo    string
	SignatureAlgo string
	SigningTime   time.Time
	ClaimedFrom   string
	CryptOK       bool
	TrustOK       bool
	SenderMatched bool
	WeakKeyCompat bool
	SignerCert    *smime.CertDetails
	Chain         []smime.CertChainNode
}

func (a *App) closeSMIMEDialogs() {
	a.smimeCertOpen = false
	a.smimeEncryptOpen = false
	a.smimeSigOpen = false
}

func (a *App) openSMIMECertDialog(v smimeCertView) {
	a.closeSMIMEDialogs()
	a.smimeCert = v
	a.smimeCertOpen = true
}

func (a *App) openSMIMEEncryptDialog(v smimeEncryptView) {
	a.closeSMIMEDialogs()
	a.smimeEncrypt = v
	a.smimeEncryptOpen = true
}

func (a *App) openSMIMESigDialog(v smimeSigView) {
	a.closeSMIMEDialogs()
	a.smimeSig = v
	a.smimeSigOpen = true
}

func smimeSourceLabel(src string) string {
	switch src {
	case core.CertSourceCardDAV:
		return i18n.T("smime.source.carddav")
	case core.CertSourceMailCard:
		return i18n.T("smime.source.mail_card")
	case core.CertSourceMailSig:
		return i18n.T("smime.source.mail_sig")
	case core.CertSourceSystem:
		return i18n.T("smime.source.system")
	case core.CertSourceImported:
		return i18n.T("smime.source.imported")
	default:
		return src
	}
}

func smimeChainFromCore(nodes []core.SMIMECertChainNode) []smime.CertChainNode {
	if len(nodes) == 0 {
		return nil
	}
	out := make([]smime.CertChainNode, len(nodes))
	for i, n := range nodes {
		out[i] = smime.CertChainNode{
			Subject:       n.Subject,
			Issuer:        n.Issuer,
			PublicKeyAlgo: n.PublicKeyAlgo,
			NotBefore:     n.NotBefore,
			NotAfter:      n.NotAfter,
			SHA256:        n.SHA256,
			Role:          n.Role,
			SelfSigned:    n.SelfSigned,
			Status:        n.Status,
			Issues:        slices.Clone(n.Issues),
		}
	}
	return out
}

func certChainRoleLabel(role string) string {
	switch role {
	case "root":
		return i18n.T("smime.cert.role_root")
	case "intermediate":
		return i18n.T("smime.cert.role_intermediate")
	case "leaf":
		return i18n.T("smime.cert.role_leaf")
	default:
		return role
	}
}

func smimeDNFromCore(attrs []core.SMIMECertDNAttr) []smime.CertDNAttr {
	if len(attrs) == 0 {
		return nil
	}
	out := make([]smime.CertDNAttr, len(attrs))
	for i, a := range attrs {
		out[i] = smime.CertDNAttr{Key: a.Key, Value: a.Value}
	}
	return out
}

func certViewFromDetails(d smime.CertDetails, verified, trusted bool, source, statusErr string, chain []smime.CertChainNode) smimeCertView {
	return smimeCertView{
		CertDetails: d,
		Chain:       chain,
		SourceLabel: smimeSourceLabel(source),
		Verified:    verified,
		Trusted:     trusted,
		StatusError: statusErr,
	}
}

func certViewFromCoreCert(c core.SMIMECertificate) smimeCertView {
	return certViewFromDetails(smime.CertDetails{
		Subject:       c.Subject,
		SubjectDN:     c.SubjectDN,
		SubjectAttrs:  smimeDNFromCore(c.SubjectAttrs),
		Issuer:        c.Issuer,
		IssuerDN:      c.IssuerDN,
		IssuerAttrs:   smimeDNFromCore(c.IssuerAttrs),
		Emails:        c.Emails,
		SerialNumber:  c.SerialNumber,
		NotBefore:     c.NotBefore,
		NotAfter:      c.NotAfter,
		PublicKeyAlgo: c.PublicKeyAlgo,
		SignatureAlgo: c.SignatureAlgo,
		KeyUsages:     c.KeyUsages,
		ExtKeyUsages:  c.ExtKeyUsages,
		SHA256:        c.SHA256,
		SHA1:          c.SHA1,
	}, false, c.Trusted, c.Source, c.TrustErr, smimeChainFromCore(c.Chain))
}

func certViewFromIdentity(id core.SMIMEIdentity) smimeCertView {
	src := i18n.T("smime.cert.software")
	if id.Hardware {
		src = i18n.T("smime.cert.hardware")
	}
	return smimeCertView{
		CertDetails: smime.CertDetails{
			Subject:       id.Subject,
			SubjectDN:     id.SubjectDN,
			SubjectAttrs:  smimeDNFromCore(id.SubjectAttrs),
			Issuer:        id.Issuer,
			IssuerDN:      id.IssuerDN,
			IssuerAttrs:   smimeDNFromCore(id.IssuerAttrs),
			Emails:        id.Emails,
			SerialNumber:  id.SerialNumber,
			NotBefore:     id.NotBefore,
			NotAfter:      id.NotAfter,
			PublicKeyAlgo: id.PublicKeyAlgo,
			SignatureAlgo: id.SignatureAlgo,
			KeyUsages:     id.KeyUsages,
			ExtKeyUsages:  id.ExtKeyUsages,
			SHA256:        id.SHA256,
			SHA1:          id.SHA1,
		},
		Chain:       smimeChainFromCore(id.Chain),
		SourceLabel: src,
		Trusted:     id.CanSign || id.CanEncrypt,
	}
}

func formatFingerprintHex(hexStr string) string {
	clean := strings.ToUpper(strings.TrimSpace(hexStr))
	if clean == "" {
		return ""
	}
	if strings.Contains(clean, ":") {
		return clean
	}
	var sb strings.Builder
	for i := 0; i+1 < len(clean); i += 2 {
		if sb.Len() > 0 {
			sb.WriteByte(':')
		}
		sb.WriteString(clean[i : i+2])
	}
	if len(clean)%2 != 0 {
		if sb.Len() > 0 {
			sb.WriteByte(':')
		}
		sb.WriteByte(clean[len(clean)-1])
	}
	return sb.String()
}

func formatCertUsages(keyUsages, extKeyUsages []string) string {
	parts := make([]string, 0, len(keyUsages)+len(extKeyUsages))
	for _, u := range keyUsages {
		k := "smime.usage." + u
		if v := i18n.T(k); v != k {
			parts = append(parts, v)
		} else {
			parts = append(parts, u)
		}
	}
	for _, u := range extKeyUsages {
		k := "smime.usage." + u
		if v := i18n.T(k); v != k {
			parts = append(parts, v)
		} else {
			parts = append(parts, u)
		}
	}
	return strings.Join(parts, " · ")
}

func certDetailRow(label, val, sub string, mono bool) {
	if val == "" {
		return
	}
	c := ui.Current()
	t, th := theme.Of(), ui.Untrack(c.Theme)
	ui.Column().Style(style.Width(style.Fill), style.Gap(th.Space(0.5))).Children(func() {
		kit.Text(label, t.Text.Xs).Style(style.TextColor(t.Muted))
		txt := kit.Text(val, t.Text.Xs).Style(style.FontWeight(500)).Selectable()
		if mono {
			txt.Style(style.Font(theme.Mono))
		}
		if sub != "" && sub != val {
			kit.Text(sub, t.Text.Xs).Style(style.TextColor(t.Muted)).Selectable()
		}
	})
}

func formatCertValidity(notBefore, notAfter time.Time) string {
	if !notBefore.IsZero() && !notAfter.IsZero() {
		return notBefore.Local().Format("2006-01-02 15:04") + " – " + notAfter.Local().Format("2006-01-02 15:04")
	}
	if !notAfter.IsZero() {
		return notAfter.Local().Format("2006-01-02 15:04")
	}
	return ""
}

func certDNDetailRow(label, primary string, attrs []smime.CertDNAttr, fallbackDN string) {
	if primary == "" && len(attrs) == 0 && fallbackDN == "" {
		return
	}
	c := ui.Current()
	t, th := theme.Of(), ui.Untrack(c.Theme)
	ui.Column().Style(style.Width(style.Fill), style.Gap(th.Space(0.75))).Children(func() {
		kit.Text(label, t.Text.Xs).Style(style.TextColor(t.Muted))
		if primary != "" {
			kit.Text(primary, t.Text.Xs).Style(style.FontWeight(500)).Selectable()
		}
		if len(attrs) > 0 {
			ui.Column().Style(style.Width(style.Fill), style.Gap(th.Space(0.5))).Children(func() {
				for _, attr := range attrs {
					ui.Row().Style(style.Width(style.Fill), style.Gap(th.Space(2)), style.Align(style.Start)).Children(func() {
						kit.Text(attr.Key, t.Text.Xs).Style(style.Font(theme.Mono), style.TextColor(t.Muted), style.MinWidth(92), style.NoShrink(true))
						kit.Text(attr.Value, t.Text.Xs).Style(style.TextColor(t.Muted), style.Grow(1), style.Shrink(1)).Selectable()
					})
				}
			})
		} else if fallbackDN != "" && fallbackDN != primary {
			kit.Text(fallbackDN, t.Text.Xs).Style(style.TextColor(t.Muted)).Selectable()
		}
	})
}

func (a *App) smimeCertDialog() {
	if !a.smimeCertOpen {
		return
	}
	c := ui.Current()
	v := a.smimeCert
	t, th := theme.Of(), ui.Untrack(c.Theme)
	firstEmail := ""
	if len(v.Emails) > 0 {
		firstEmail = v.Emails[0]
	}
	desc := cmp.Or(v.Subject, firstEmail)

	kit.Dialog(live.Sig(&a.smimeCertOpen), i18n.T("smime.cert.detail_title"), kit.DialogOpts{
		Size:  kit.DialogMd,
		Desc:  desc,
		Close: i18n.T("common.close"),
	}, func() {
		ui.Column().Style(style.Width(style.Fill), style.Gap(th.Space(3))).Children(func() {
			tone, icon, statusColor, statusKey := kit.ToneWarning, "triangle-alert", t.WarningText, "smime.cert.status_untrusted"
			if v.Verified {
				tone, icon, statusColor, statusKey = kit.ToneSuccess, "circle-check", t.SuccessText, "smime.cert.status_verified"
			} else if v.Trusted {
				tone, icon, statusColor, statusKey = kit.ToneSuccess, "circle-check", t.SuccessText, "smime.cert.status_trusted"
			}
			expired := !v.NotAfter.IsZero() && time.Now().After(v.NotAfter)
			hasSigTime := !v.SigningTime.IsZero()
			validAtSig := true
			if hasSigTime {
				validAtSig = (v.NotBefore.IsZero() || !v.SigningTime.Before(v.NotBefore)) &&
					(v.NotAfter.IsZero() || !v.SigningTime.After(v.NotAfter))
			}

			kit.Block(ui.Column(), tone).Style(style.Width(style.Fill), style.Padding(th.Space(2.5), th.Space(3)), style.Gap(th.Space(1))).Children(func() {
				ui.Row().Style(style.Width(style.Fill), style.Gap(th.Space(2)), style.Align(style.Center)).Children(func() {
					ui.Icon(icons.Get(icon)).Style(style.Width(theme.IconSm), style.Height(theme.IconSm), style.TextColor(statusColor))
					kit.Text(i18n.T(statusKey), t.Text.Sm).Style(style.FontWeight(500), style.TextColor(statusColor), style.Grow(1), style.Shrink(1))
				})
				if (v.Verified || v.Trusted) && len(v.Chain) > 1 && v.Chain[0].Role == "root" {
					kit.Text(i18n.Tf("smime.cert.trusted_via_root", cmp.Or(v.Chain[0].Subject, v.Chain[0].Issuer)), t.Text.Xs).Style(style.TextColor(statusColor)).Selectable()
				}
				if v.StatusError != "" && !v.Verified && !v.Trusted {
					kit.Text(v.StatusError, t.Text.Xs).Style(style.TextColor(statusColor)).Selectable()
				}
			})

			kit.Block(ui.Column(), kit.ToneOutline).Style(style.Width(style.Fill), style.Padding(th.Space(2.5), th.Space(3)), style.Gap(th.Space(2.5))).Children(func() {
				certDNDetailRow(i18n.T("smime.cert.field_subject"), cmp.Or(v.Subject, firstEmail), v.SubjectAttrs, v.SubjectDN)
				if len(v.Emails) > 0 {
					certDetailRow(i18n.T("smime.cert.field_email"), strings.Join(v.Emails, ", "), "", false)
				}
				certDNDetailRow(i18n.T("smime.cert.field_issuer"), v.Issuer, v.IssuerAttrs, v.IssuerDN)
				if validity := formatCertValidity(v.NotBefore, v.NotAfter); validity != "" {
					ui.Column().Style(style.Width(style.Fill), style.Gap(th.Space(0.5))).Children(func() {
						kit.Text(i18n.T("smime.cert.field_validity"), t.Text.Xs).Style(style.TextColor(t.Muted))
						ui.Row().Style(style.Width(style.Fill), style.Wrap(true), style.Gap(th.Space(1.5)), style.Align(style.Center)).Children(func() {
							kit.Text(validity, t.Text.Xs).Style(style.FontWeight(500)).Selectable()
							if expired {
								badgeTone := kit.BadgeDanger
								if hasSigTime && validAtSig {
									badgeTone = kit.BadgeWarning
								}
								kit.BadgeWith(i18n.T("smime.cert.status_expired"), kit.BadgeOpts{Tone: badgeTone})
							}
						})
						if hasSigTime {
							sigTimeStr := v.SigningTime.Local().Format("2006-01-02 15:04")
							if !validAtSig {
								kit.Text(i18n.Tf("smime.cert.invalid_at_signing", sigTimeStr), t.Text.Xs).Style(style.TextColor(t.DangerText)).Selectable()
							} else if expired {
								kit.Text(i18n.Tf("smime.cert.valid_at_signing", sigTimeStr), t.Text.Xs).Style(style.TextColor(t.Muted)).Selectable()
							}
						}
					})
				}
				certDetailRow(i18n.T("smime.cert.field_source"), v.SourceLabel, "", false)
			})

			if len(v.Chain) > 1 {
				kit.Block(ui.Column(), kit.ToneOutline).Style(style.Width(style.Fill), style.Padding(th.Space(2.5), th.Space(3)), style.Gap(th.Space(2))).Children(func() {
					kit.Text(i18n.T("smime.cert.chain"), t.Text.Xs).Style(style.TextColor(t.Muted))
					for i, node := range v.Chain {
						indent := float32(i) * th.Space(3)
						nodeStatus := node.Status
						if nodeStatus == "" {
							if v.Verified || v.Trusted {
								nodeStatus = smime.CertChainStatusTrusted
							} else {
								nodeStatus = smime.CertChainStatusUntrusted
							}
						}
						var statusIcon string
						var statusIconColor style.Color
						var statusTone kit.BadgeTone
						var statusBadgeKey string
						switch nodeStatus {
						case smime.CertChainStatusTrusted:
							statusIcon = "circle-check"
							statusIconColor = t.SuccessText
							statusTone = kit.BadgeSuccess
							switch node.Role {
							case "root":
								statusBadgeKey = "smime.cert.root_trusted"
							case "intermediate":
								statusBadgeKey = "smime.cert.chain_trusted"
							default:
								statusBadgeKey = "smime.cert.leaf_trusted"
							}
						case smime.CertChainStatusFailed:
							statusIcon = "circle-x"
							statusIconColor = t.DangerText
							statusTone = kit.BadgeDanger
							if node.Role == "root" && slices.Contains(node.Issues, smime.CertIssueUntrustedRoot) {
								statusBadgeKey = "smime.cert.root_untrusted"
							} else {
								statusBadgeKey = "smime.cert.node_failed"
							}
						default:
							statusIcon = "triangle-alert"
							statusIconColor = t.WarningText
							statusTone = kit.BadgeWarning
							if i == 0 && node.Role != "root" {
								statusBadgeKey = "smime.cert.chain_missing_root"
							} else {
								statusBadgeKey = "smime.cert.node_untrusted"
							}
						}
						ui.Column().Style(style.Width(style.Fill), style.Padding(0, 0, 0, indent), style.Gap(th.Space(0.5))).Children(func() {
							ui.Row().Style(style.Width(style.Fill), style.Wrap(true), style.Gap(th.Space(1.5)), style.Align(style.Center)).Children(func() {
								prefix := ""
								if i > 0 {
									prefix = "└─ "
								}
								name := cmp.Or(node.Subject, node.Issuer)
								if prefix != "" {
									kit.Text(prefix, t.Text.Xs).Style(style.TextColor(t.Muted))
								}
								ui.Icon(icons.Get(statusIcon)).Style(style.Width(theme.IconXs), style.Height(theme.IconXs), style.TextColor(statusIconColor))
								kit.Text(name, t.Text.Xs).Style(style.FontWeight(500)).Selectable()
								kit.BadgeWith(certChainRoleLabel(node.Role), kit.BadgeOpts{Tone: kit.BadgeOutline, Muted: true})
								kit.BadgeWith(i18n.T(statusBadgeKey), kit.BadgeOpts{Tone: statusTone})
							})
							subPad := float32(0)
							if i > 0 {
								subPad = th.Space(3)
							}
							if node.PublicKeyAlgo != "" {
								kit.Text(node.PublicKeyAlgo, t.Text.Xs).Style(style.TextColor(t.Muted), style.Padding(0, 0, 0, subPad))
							}
							if len(node.Issues) > 0 {
								kit.Text(core.FormatTrustIssues(node.Issues), t.Text.Xs).Style(style.TextColor(t.DangerText), style.Padding(0, 0, 0, subPad)).Selectable()
							}
						})
					}
				})
			}

			sha256Colon := formatFingerprintHex(v.SHA256)
			sha1Colon := formatFingerprintHex(v.SHA1)
			usages := formatCertUsages(v.KeyUsages, v.ExtKeyUsages)
			if v.SerialNumber != "" || v.PublicKeyAlgo != "" || v.SignatureAlgo != "" || usages != "" || sha256Colon != "" || sha1Colon != "" {
				kit.Block(ui.Column(), kit.ToneOutline).Style(style.Width(style.Fill), style.Padding(th.Space(2.5), th.Space(3)), style.Gap(th.Space(2.5))).Children(func() {
					certDetailRow(i18n.T("smime.cert.field_serial"), v.SerialNumber, "", true)
					certDetailRow(i18n.T("smime.cert.field_pubkey"), v.PublicKeyAlgo, "", false)
					certDetailRow(i18n.T("smime.cert.field_sigalg"), v.SignatureAlgo, "", false)
					certDetailRow(i18n.T("smime.cert.field_usage"), usages, "", false)
					if sha256Colon != "" {
						ui.Column().Style(style.Width(style.Fill), style.Gap(th.Space(0.5))).Children(func() {
							ui.Row().Style(style.Width(style.Fill), style.Align(style.Center)).Children(func() {
								kit.Text(i18n.T("smime.cert.field_sha256"), t.Text.Xs).Style(style.TextColor(t.Muted), style.Grow(1))
								kit.Button(i18n.T("smime.cert.copy_fp"), kit.ButtonOpts{Variant: kit.Ghost, Size: kit.SizeXs, Icon: "copy"}).OnClick(func() {
									defer live.Bump()
									c.WriteClipboard(sha256Colon)
									a.toastAs(kit.ToastSuccess, i18n.T("smime.cert.copied"))
								})
							})
							kit.Text(sha256Colon, t.Text.Xs).Style(style.Font(theme.Mono)).Selectable()
						})
					}
					certDetailRow(i18n.T("smime.cert.field_sha1"), sha1Colon, "", true)
				})
			}
		})
	}, func() {
		kit.Button(i18n.T("common.close"), kit.ButtonOpts{}).AutoFocus().OnClick(func() {
			defer live.Bump()
			a.smimeCertOpen = false
		})
	})
}

func (a *App) smimeEncryptDialog() {
	if !a.smimeEncryptOpen {
		return
	}
	c := ui.Current()
	v := a.smimeEncrypt
	t, th := theme.Of(), ui.Untrack(c.Theme)

	kit.Dialog(live.Sig(&a.smimeEncryptOpen), i18n.T("smime.encrypt_detail.title"), kit.DialogOpts{
		Size:  kit.DialogMd,
		Desc:  v.Subject,
		Close: i18n.T("common.close"),
	}, func() {
		ui.Column().Style(style.Width(style.Fill), style.Gap(th.Space(3))).Children(func() {
			subKey := "smime.encrypt_detail.no_sig"
			structKey := "smime.encrypt_detail.structure_enc_only"
			if v.HasSignature {
				subKey = "smime.encrypt_detail.with_sig"
				structKey = "smime.encrypt_detail.structure_signed_enc"
			}
			kit.Block(ui.Column(), kit.ToneSuccess).Style(style.Width(style.Fill), style.Padding(th.Space(2.5), th.Space(3)), style.Gap(th.Space(1))).Children(func() {
				ui.Row().Style(style.Width(style.Fill), style.Gap(th.Space(2)), style.Align(style.Center)).Children(func() {
					ui.Icon(icons.Get("lock")).Style(style.Width(theme.IconSm), style.Height(theme.IconSm), style.TextColor(t.SuccessText))
					kit.Text(i18n.T("smime.encrypt_detail.status_ok"), t.Text.Sm).Style(style.FontWeight(500), style.TextColor(t.SuccessText), style.Grow(1), style.Shrink(1))
				})
				kit.Text(i18n.T(subKey), t.Text.Xs).Style(style.TextColor(t.SuccessText))
			})

			methodLabel := i18n.T("smime.encrypt_detail.method_local")
			if v.Hardware {
				methodLabel = i18n.T("smime.encrypt_detail.method_hardware")
			} else if v.DecryptCert != nil {
				methodLabel = i18n.T("smime.encrypt_detail.method_software")
			}

			kit.Block(ui.Column(), kit.ToneOutline).Style(style.Width(style.Fill), style.Padding(th.Space(2.5), th.Space(3)), style.Gap(th.Space(2.5))).Children(func() {
				certDetailRow(i18n.T("smime.encrypt_detail.method"), methodLabel, "", false)
				certDetailRow(i18n.T("smime.encrypt_detail.structure"), i18n.T(structKey), "", false)
				certDetailRow(i18n.T("smime.encrypt_detail.cipher"), v.ContentCipher, "", true)
				certDetailRow(i18n.T("smime.encrypt_detail.key_algo"), v.KeyEncryptionAlgo, "", false)
				if v.RecipientCount > 0 {
					certDetailRow(i18n.T("smime.encrypt_detail.recipients"), i18n.Tf("smime.encrypt_detail.recipients_count", strconv.Itoa(v.RecipientCount)), "", false)
				}
				if v.AttachmentCount > 0 {
					certDetailRow(i18n.T("smime.encrypt_detail.attachments"), i18n.Tf("smime.encrypt_detail.attachments_count", strconv.Itoa(v.AttachmentCount)), "", false)
				}
			})

			if v.DecryptCert != nil {
				dc := *v.DecryptCert
				src := i18n.T("smime.cert.software")
				if v.Hardware {
					src = i18n.T("smime.cert.hardware")
				}
				kit.Block(ui.Column(), kit.ToneOutline).Style(style.Width(style.Fill), style.Padding(th.Space(2.5), th.Space(3)), style.Gap(th.Space(2))).Children(func() {
					kit.Text(i18n.T("smime.encrypt_detail.cert_heading"), t.Text.Xs).Style(style.TextColor(t.Muted))
					firstEmail := ""
					if len(dc.Emails) > 0 {
						firstEmail = dc.Emails[0]
					}
					certDetailRow(i18n.T("smime.cert.field_subject"), cmp.Or(dc.Subject, firstEmail), "", false)
					if len(dc.Emails) > 0 {
						certDetailRow(i18n.T("smime.cert.field_email"), strings.Join(dc.Emails, ", "), "", false)
					}
					certDetailRow(i18n.T("smime.cert.field_issuer"), dc.Issuer, "", false)
					certDetailRow(i18n.T("smime.cert.field_validity"), formatCertValidity(dc.NotBefore, dc.NotAfter), "", false)
					ui.Row().Children(func() {
						kit.Button(i18n.T("smime.encrypt_detail.view_cert"), kit.ButtonOpts{Variant: kit.Outline, Size: kit.SizeSm}).OnClick(func() {
							defer live.Bump()
							a.openSMIMECertDialog(certViewFromDetails(dc, false, true, src, "", nil))
						})
					})
				})
			}
		})
	}, func() {
		kit.Button(i18n.T("common.close"), kit.ButtonOpts{}).AutoFocus().OnClick(func() {
			defer live.Bump()
			a.smimeEncryptOpen = false
		})
	})
}

func sigFormatLabel(format string) string {
	switch format {
	case "detached":
		return i18n.T("smime.sig_detail.format_detached")
	case "opaque":
		return i18n.T("smime.sig_detail.format_opaque")
	case "enveloped":
		return i18n.T("smime.sig_detail.format_enveloped")
	default:
		return format
	}
}

func (a *App) smimeSigDialog() {
	if !a.smimeSigOpen {
		return
	}
	c := ui.Current()
	v := a.smimeSig
	t, th := theme.Of(), ui.Untrack(c.Theme)
	desc := cmp.Or(v.Signer, v.ClaimedFrom, v.Subject)

	kit.Dialog(live.Sig(&a.smimeSigOpen), i18n.T("smime.sig_detail.title"), kit.DialogOpts{
		Size:  kit.DialogMd,
		Desc:  desc,
		Close: i18n.T("common.close"),
	}, func() {
		ui.Column().Style(style.Width(style.Fill), style.Gap(th.Space(3))).Children(func() {
			tone, icon, statusColor, statusKey := kit.ToneWarning, "triangle-alert", t.WarningText, "smime.sig_detail.status_fail"
			if v.Verified {
				tone, icon, statusColor, statusKey = kit.ToneSuccess, "circle-check", t.SuccessText, "smime.sig_detail.status_ok"
			}
			kit.Block(ui.Column(), tone).Style(style.Width(style.Fill), style.Padding(th.Space(2.5), th.Space(3)), style.Gap(th.Space(1))).Children(func() {
				ui.Row().Style(style.Width(style.Fill), style.Gap(th.Space(2)), style.Align(style.Center)).Children(func() {
					ui.Icon(icons.Get(icon)).Style(style.Width(theme.IconSm), style.Height(theme.IconSm), style.TextColor(statusColor))
					kit.Text(i18n.T(statusKey), t.Text.Sm).Style(style.FontWeight(500), style.TextColor(statusColor), style.Grow(1), style.Shrink(1))
				})
				if v.Verified && len(v.Chain) > 1 && v.Chain[0].Role == "root" {
					kit.Text(i18n.Tf("smime.cert.trusted_via_root", cmp.Or(v.Chain[0].Subject, v.Chain[0].Issuer)), t.Text.Xs).Style(style.TextColor(statusColor)).Selectable()
				}
				if !v.Verified && v.StatusError != "" {
					kit.Text(v.StatusError, t.Text.Xs).Style(style.TextColor(statusColor)).Selectable()
				}
			})

			checkRow := func(title string, badgeTone kit.BadgeTone, badgeKey, detail string) {
				ui.Column().Style(style.Width(style.Fill), style.Gap(th.Space(0.5))).Children(func() {
					ui.Row().Style(style.Width(style.Fill), style.Align(style.Center), style.Gap(th.Space(2))).Children(func() {
						kit.Text(title, t.Text.Xs).Style(style.FontWeight(500), style.Grow(1), style.Shrink(1))
						kit.BadgeWith(i18n.T(badgeKey), kit.BadgeOpts{Tone: badgeTone})
					})
					kit.Text(detail, t.Text.Xs).Style(style.TextColor(t.Muted)).Selectable()
				})
			}

			kit.Block(ui.Column(), kit.ToneOutline).Style(style.Width(style.Fill), style.Padding(th.Space(2.5), th.Space(3)), style.Gap(th.Space(2))).Children(func() {
				kit.Text(i18n.T("smime.sig_detail.checks"), t.Text.Xs).Style(style.TextColor(t.Muted))
				if v.CryptOK {
					checkRow(i18n.T("smime.sig_detail.check_integrity"), kit.BadgeSuccess, "smime.sig_detail.badge_pass", i18n.T("smime.sig_detail.check_integrity_ok"))
				} else {
					checkRow(i18n.T("smime.sig_detail.check_integrity"), kit.BadgeDanger, "smime.sig_detail.badge_fail", i18n.T("smime.sig_detail.check_integrity_fail"))
				}

				switch {
				case v.ClaimedFrom == "":
					checkRow(i18n.T("smime.sig_detail.check_sender"), kit.BadgeOutline, "smime.sig_detail.badge_unverified", i18n.T("smime.sig_detail.check_sender_unknown"))
				case v.SenderMatched:
					checkRow(i18n.T("smime.sig_detail.check_sender"), kit.BadgeSuccess, "smime.sig_detail.badge_pass", i18n.Tf("smime.sig_detail.check_sender_ok", v.ClaimedFrom))
				case !v.CryptOK && v.SignerCert == nil:
					checkRow(i18n.T("smime.sig_detail.check_sender"), kit.BadgeOutline, "smime.sig_detail.badge_unverified", i18n.T("smime.sig_detail.check_sender_unknown"))
				default:
					checkRow(i18n.T("smime.sig_detail.check_sender"), kit.BadgeDanger, "smime.sig_detail.badge_fail", i18n.Tf("smime.sig_detail.check_sender_fail", v.ClaimedFrom))
				}

				switch {
				case v.TrustOK:
					checkRow(i18n.T("smime.sig_detail.check_trust"), kit.BadgeSuccess, "smime.sig_detail.badge_pass", i18n.T("smime.sig_detail.check_trust_ok"))
				case !v.CryptOK && v.SignerCert == nil:
					checkRow(i18n.T("smime.sig_detail.check_trust"), kit.BadgeOutline, "smime.sig_detail.badge_unverified", i18n.T("smime.sig_detail.check_trust_fail"))
				default:
					checkRow(i18n.T("smime.sig_detail.check_trust"), kit.BadgeDanger, "smime.sig_detail.badge_fail", i18n.T("smime.sig_detail.check_trust_fail"))
				}

				policyText := i18n.T("smime.sig_detail.policy_standard")
				if v.WeakKeyCompat {
					policyText = i18n.T("smime.sig_detail.policy_weak_compat")
				}
				certDetailRow(i18n.T("smime.sig_detail.policy"), policyText, "", false)
			})

			sigTimeStr := ""
			if !v.SigningTime.IsZero() {
				sigTimeStr = v.SigningTime.Local().Format("2006-01-02 15:04:05")
			}
			formatStr := sigFormatLabel(v.Format)
			if v.Signer != "" || formatStr != "" || v.DigestAlgo != "" || v.SignatureAlgo != "" || sigTimeStr != "" {
				kit.Block(ui.Column(), kit.ToneOutline).Style(style.Width(style.Fill), style.Padding(th.Space(2.5), th.Space(3)), style.Gap(th.Space(2.5))).Children(func() {
					certDetailRow(i18n.T("smime.sig_detail.field_signer"), v.Signer, "", false)
					certDetailRow(i18n.T("smime.sig_detail.field_format"), formatStr, "", false)
					certDetailRow(i18n.T("smime.sig_detail.field_digest"), v.DigestAlgo, "", true)
					certDetailRow(i18n.T("smime.sig_detail.field_sigalg"), v.SignatureAlgo, "", true)
					certDetailRow(i18n.T("smime.sig_detail.field_time"), sigTimeStr, "", false)
				})
			}
		})
	}, func() {
		if v.SignerCert != nil {
			cert := *v.SignerCert
			kit.Button(i18n.T("smime.cert.view"), kit.ButtonOpts{Variant: kit.Outline}).OnClick(func() {
				defer live.Bump()
				cv := certViewFromDetails(cert, v.Verified, v.Verified, "", v.StatusError, v.Chain)
				cv.SigningTime = v.SigningTime
				a.openSMIMECertDialog(cv)
			})
		}
		kit.Button(i18n.T("common.close"), kit.ButtonOpts{}).AutoFocus().OnClick(func() {
			defer live.Bump()
			a.smimeSigOpen = false
		})
	})
}
