package live

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/pion/webrtc/v4"
	"github.com/pion/webrtc/v4/pkg/media"
	"github.com/pion/webrtc/v4/pkg/media/ivfreader"

	"github.com/shell-echo/sandbox/internal/composable"
)

const (
	DesktopControlDataChannel = "product-desktop-control.v1"
	BrowserControlDataChannel = "product-browser-control.v1"

	maxWebRTCSignalingBytes   = int64(96 << 10)
	maxWebRTCControlBytes     = 32 << 10
	webrtcICEGatherTimeout    = 5 * time.Second
	webrtcConnectTimeout      = 15 * time.Second
	webrtcDisconnectGrace     = 5 * time.Second
	webrtcAuthorityPollPeriod = 250 * time.Millisecond
)

type webrtcDescriptionDTO struct {
	Type string `json:"type"`
	SDP  string `json:"sdp"`
}

type desktopMediaDTO struct {
	VideoCodec          string `json:"video_codec"`
	Width               int    `json:"width"`
	Height              int    `json:"height"`
	MaxFPS              int    `json:"max_fps"`
	MaxVideoBitrateKbps int    `json:"max_video_bitrate_kbps"`
	AudioCodec          string `json:"audio_codec,omitempty"`
	MaxAudioBitrateKbps int    `json:"max_audio_bitrate_kbps,omitempty"`
}

type browserVideoDTO struct {
	Codec          string `json:"codec"`
	Width          int    `json:"width"`
	Height         int    `json:"height"`
	MaxFPS         int    `json:"max_fps"`
	MaxBitrateKbps int    `json:"max_bitrate_kbps"`
}

type desktopSignalRequestDTO struct {
	Offer                     webrtcDescriptionDTO `json:"offer"`
	Media                     desktopMediaDTO      `json:"media"`
	ControlDataChannel        bool                 `json:"control_data_channel"`
	RecordingConsentReference string               `json:"recording_consent_reference,omitempty"`
}

type desktopSignalResponseDTO struct {
	Answer          webrtcDescriptionDTO `json:"answer"`
	ConnectionID    string               `json:"connection_id"`
	AccessMode      string               `json:"access_mode"`
	Media           desktopMediaDTO      `json:"media"`
	SourceWidth     int                  `json:"source_width,omitempty"`
	SourceHeight    int                  `json:"source_height,omitempty"`
	CoordinateSpace string               `json:"coordinate_space,omitempty"`
	RecordingMode   string               `json:"recording_mode"`
}

type browserSignalRequestDTO struct {
	Offer                     webrtcDescriptionDTO `json:"offer"`
	Video                     browserVideoDTO      `json:"video"`
	ControlDataChannel        bool                 `json:"control_data_channel"`
	RecordingConsentReference string               `json:"recording_consent_reference,omitempty"`
}

type browserSignalResponseDTO struct {
	Answer          webrtcDescriptionDTO `json:"answer"`
	ConnectionID    string               `json:"connection_id"`
	AccessMode      string               `json:"access_mode"`
	Video           browserVideoDTO      `json:"video"`
	SourceWidth     int                  `json:"source_width,omitempty"`
	SourceHeight    int                  `json:"source_height,omitempty"`
	CoordinateSpace string               `json:"coordinate_space,omitempty"`
	RecordingMode   string               `json:"recording_mode"`
}

type webrtcControlEnvelopeDTO struct {
	Type     string          `json:"type"`
	Sequence int64           `json:"sequence"`
	Action   json.RawMessage `json:"action,omitempty"`
}

type webrtcInputActionDTO struct {
	Kind            string   `json:"kind"`
	Event           string   `json:"event"`
	X               *int     `json:"x,omitempty"`
	Y               *int     `json:"y,omitempty"`
	Button          int      `json:"button,omitempty"`
	DeltaX          int      `json:"delta_x,omitempty"`
	DeltaY          int      `json:"delta_y,omitempty"`
	Key             string   `json:"key,omitempty"`
	Modifiers       []string `json:"modifiers,omitempty"`
	Text            string   `json:"text,omitempty"`
	CoordinateSpace string   `json:"coordinate_space,omitempty"`
}

type webrtcControlAckDTO struct {
	Type     string `json:"type"`
	Sequence int64  `json:"sequence"`
	OK       bool   `json:"ok"`
	Text     string `json:"text,omitempty"`
}

func (s *Server) applySignalingCORS(w http.ResponseWriter, r *http.Request) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	w.Header().Add("Vary", "Origin")
	if !s.isOriginAllowed(r) {
		http.Error(w, "origin not allowed", http.StatusForbidden)
		return false
	}
	if origin == "" {
		return true
	}
	w.Header().Set("Access-Control-Allow-Origin", origin)
	w.Header().Set("Access-Control-Allow-Methods", "POST, OPTIONS")
	w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, Accept")
	return true
}

func (s *Server) handleWebRTCSignal(w http.ResponseWriter, r *http.Request, protocol string) {
	w.Header().Set("Cache-Control", "no-store")
	if !s.applySignalingCORS(w, r) {
		return
	}
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
		return
	}
	deskOK, browOK := s.SupportsWebRTC()
	if (protocol == ProtocolDesktop && !deskOK) || (protocol == ProtocolBrowserLive && !browOK) {
		http.Error(w, "webrtc live streaming is not enabled on this host", http.StatusNotImplemented)
		return
	}

	rawTicket, ok := extractAuthTicket(r.Header.Values("Authorization"))
	r.Header.Del("Authorization")
	if !ok {
		w.Header().Set("WWW-Authenticate", "Ticket")
		http.Error(w, http.StatusText(http.StatusUnauthorized), http.StatusUnauthorized)
		return
	}

	limited := io.LimitReader(r.Body, maxWebRTCSignalingBytes+1)
	rawBody, err := io.ReadAll(limited)
	if err != nil || int64(len(rawBody)) > maxWebRTCSignalingBytes {
		http.Error(w, "signaling payload too large or unreadable", http.StatusRequestEntityTooLarge)
		return
	}

	var (
		offer           webrtcDescriptionDTO
		wantControlDC   bool
		videoOpts       composable.SlotVideoOptions
		negotiatedMedia desktopMediaDTO
		negotiatedVideo browserVideoDTO
		controlLabel    string
	)
	if protocol == ProtocolDesktop {
		var req desktopSignalRequestDTO
		if err := decodeStrictJSONBytes(rawBody, &req); err != nil {
			http.Error(w, "invalid desktop signaling payload", http.StatusBadRequest)
			return
		}
		if req.Offer.Type != "offer" || strings.TrimSpace(req.Offer.SDP) == "" {
			http.Error(w, "valid SDP offer is required", http.StatusBadRequest)
			return
		}
		if req.Media.VideoCodec != "" && !strings.EqualFold(req.Media.VideoCodec, "video/VP8") {
			http.Error(w, "only video/VP8 is supported", http.StatusBadRequest)
			return
		}
		offer = req.Offer
		wantControlDC = req.ControlDataChannel
		videoOpts = s.normalizeLiveVideoOpts(req.Media.Width, req.Media.Height, req.Media.MaxFPS, req.Media.MaxVideoBitrateKbps)
		negotiatedMedia = desktopMediaDTO{
			VideoCodec:          "video/VP8",
			Width:               videoOpts.Width,
			Height:              videoOpts.Height,
			MaxFPS:              videoOpts.MaxFPS,
			MaxVideoBitrateKbps: videoOpts.MaxBitrateKbps,
		}
		controlLabel = DesktopControlDataChannel
	} else {
		var req browserSignalRequestDTO
		if err := decodeStrictJSONBytes(rawBody, &req); err != nil {
			http.Error(w, "invalid browser signaling payload", http.StatusBadRequest)
			return
		}
		if req.Offer.Type != "offer" || strings.TrimSpace(req.Offer.SDP) == "" {
			http.Error(w, "valid SDP offer is required", http.StatusBadRequest)
			return
		}
		if req.Video.Codec != "" && !strings.EqualFold(req.Video.Codec, "video/VP8") {
			http.Error(w, "only video/VP8 is supported", http.StatusBadRequest)
			return
		}
		offer = req.Offer
		wantControlDC = req.ControlDataChannel
		videoOpts = s.normalizeLiveVideoOpts(req.Video.Width, req.Video.Height, req.Video.MaxFPS, req.Video.MaxBitrateKbps)
		negotiatedVideo = browserVideoDTO{
			Codec:          "video/VP8",
			Width:          videoOpts.Width,
			Height:         videoOpts.Height,
			MaxFPS:         videoOpts.MaxFPS,
			MaxBitrateKbps: videoOpts.MaxBitrateKbps,
		}
		controlLabel = BrowserControlDataChannel
	}

	consumed, err := s.authority.ConsumeTicket(r.Context(), rawTicket, protocol)
	rawTicket = ""
	if err != nil {
		w.Header().Set("WWW-Authenticate", "Ticket")
		status := http.StatusUnauthorized
		if errors.Is(err, ErrForbidden) || errors.Is(err, ErrControlStale) || errors.Is(err, ErrSlotUnavailable) {
			status = http.StatusForbidden
		}
		http.Error(w, http.StatusText(status), status)
		return
	}

	if consumed.AccessMode == composable.AccessModeView && wantControlDC {
		http.Error(w, "view mode forbids control_data_channel", http.StatusForbidden)
		return
	}
	if consumed.AccessMode == composable.AccessModeControl && !wantControlDC {
		http.Error(w, "control mode requires control_data_channel=true", http.StatusBadRequest)
		return
	}

	videoOpts.Display = consumed.Binding.Display
	if videoOpts.Display == "" {
		videoOpts.Display = ":99"
	}

	me := &webrtc.MediaEngine{}
	if err := me.RegisterCodec(webrtc.RTPCodecParameters{
		RTPCodecCapability: webrtc.RTPCodecCapability{
			MimeType:  webrtc.MimeTypeVP8,
			ClockRate: 90000,
		},
		PayloadType: 96,
	}, webrtc.RTPCodecTypeVideo); err != nil {
		http.Error(w, "failed to configure VP8 codec", http.StatusInternalServerError)
		return
	}
	var se webrtc.SettingEngine
	se.SetIncludeLoopbackCandidate(true)
	se.SetIPFilter(func(ip net.IP) bool {
		return ip != nil && ip.IsLoopback()
	})
	api := webrtc.NewAPI(webrtc.WithMediaEngine(me), webrtc.WithSettingEngine(se))
	pc, err := api.NewPeerConnection(webrtc.Configuration{})
	if err != nil {
		http.Error(w, "failed to create WebRTC peer", http.StatusInternalServerError)
		return
	}

	videoTrack, err := webrtc.NewTrackLocalStaticSample(
		webrtc.RTPCodecCapability{MimeType: webrtc.MimeTypeVP8, ClockRate: 90000},
		"video",
		"sandbox-live",
	)
	if err != nil {
		_ = pc.Close()
		http.Error(w, "failed to create VP8 video track", http.StatusInternalServerError)
		return
	}
	if _, err := pc.AddTrack(videoTrack); err != nil {
		_ = pc.Close()
		http.Error(w, "failed to attach VP8 video track", http.StatusInternalServerError)
		return
	}

	if err := pc.SetRemoteDescription(webrtc.SessionDescription{
		Type: webrtc.SDPTypeOffer,
		SDP:  offer.SDP,
	}); err != nil {
		_ = pc.Close()
		http.Error(w, "invalid SDP offer", http.StatusBadRequest)
		return
	}
	answer, err := pc.CreateAnswer(nil)
	if err != nil {
		_ = pc.Close()
		http.Error(w, "failed to create SDP answer", http.StatusInternalServerError)
		return
	}
	gatherComplete := webrtc.GatheringCompletePromise(pc)
	if err := pc.SetLocalDescription(answer); err != nil {
		_ = pc.Close()
		http.Error(w, "failed to set local SDP description", http.StatusInternalServerError)
		return
	}
	select {
	case <-gatherComplete:
	case <-time.After(webrtcICEGatherTimeout):
	case <-r.Context().Done():
		_ = pc.Close()
		return
	}

	peerCtx, peerCancel := context.WithCancel(context.Background())
	var (
		closeOnce           sync.Once
		streamMu            sync.Mutex
		videoStream         composable.SlotVideoStream
		desktopInputSession composable.SlotDesktopInputSession
		browserLiveSession  composable.SlotBrowserLiveSession
		unregister          func()
		tornDown            bool
		discMu              sync.Mutex
		discTimer           *time.Timer
	)
	teardown := func(_ string) {
		closeOnce.Do(func() {
			peerCancel()
			discMu.Lock()
			if discTimer != nil {
				discTimer.Stop()
				discTimer = nil
			}
			discMu.Unlock()

			streamMu.Lock()
			tornDown = true
			st := videoStream
			videoStream = nil
			deskIn := desktopInputSession
			desktopInputSession = nil
			browSess := browserLiveSession
			browserLiveSession = nil
			unreg := unregister
			unregister = nil
			streamMu.Unlock()

			if deskIn != nil {
				_ = deskIn.Close()
			}
			if browSess != nil {
				_ = browSess.Close()
			}
			if st != nil {
				_ = st.Close()
			}
			_ = pc.Close()
			if unreg != nil {
				unreg()
			}
		})
	}

	unreg, err := s.authority.RegisterActiveConn(consumed, teardown)
	if err != nil {
		_ = pc.Close()
		peerCancel()
		status := http.StatusServiceUnavailable
		if errors.Is(err, ErrControlStale) || errors.Is(err, ErrSlotUnavailable) || errors.Is(err, ErrTicketRevoked) {
			status = http.StatusForbidden
		}
		http.Error(w, err.Error(), status)
		return
	}
	// Atomically bind unreg under streamMu so a concurrent RevokeConnection
	// racing with RegisterActiveConn can never skip unregistering or race on it.
	var lateUnreg func()
	streamMu.Lock()
	if tornDown {
		lateUnreg = unreg
	} else {
		unregister = unreg
	}
	streamMu.Unlock()
	if lateUnreg != nil {
		lateUnreg()
		http.Error(w, "connection revoked", http.StatusForbidden)
		return
	}

	var (
		openedStream  composable.SlotVideoStream
		sourceWidth   int
		sourceHeight  int
		activeBrowser composable.SlotBrowserLiveSession
		activeDeskIn  composable.SlotDesktopInputSession
		negotiatedW   = videoOpts.Width
		negotiatedH   = videoOpts.Height
	)

	if protocol == ProtocolBrowserLive {
		browserOpener, ok := s.mediaDriver.(composable.SlotBrowserLiveOpener)
		if !ok {
			teardown("browser live media unsupported")
			http.Error(w, "browser live streaming is not supported on this host", http.StatusNotImplemented)
			return
		}
		cdpPort := consumed.Binding.CDPPort
		if cdpPort <= 0 {
			cdpPort = 9222
		}
		browSess, openErr := browserOpener.OpenSlotBrowserLiveSession(peerCtx, consumed.Binding.SlotID, consumed.Binding.ResourceKind, composable.SlotBrowserLiveOptions{
			CDPPort:        cdpPort,
			Width:          videoOpts.Width,
			Height:         videoOpts.Height,
			MaxFPS:         videoOpts.MaxFPS,
			MaxBitrateKbps: videoOpts.MaxBitrateKbps,
		})
		if openErr != nil {
			teardown("browser live stream open failed")
			http.Error(w, "failed to start browser live video stream", http.StatusBadGateway)
			return
		}
		sourceWidth, sourceHeight = browSess.SourceSize()
		if sourceWidth <= 0 || sourceHeight <= 0 {
			sourceWidth, sourceHeight = videoOpts.Width, videoOpts.Height
		}
		negotiatedW, negotiatedH = composable.FitVideoDimensions(sourceWidth, sourceHeight, videoOpts.Width, videoOpts.Height)
		negotiatedVideo.Width = negotiatedW
		negotiatedVideo.Height = negotiatedH
		activeBrowser = browSess
		openedStream = browSess.VideoStream()
	} else {
		// Desktop X11 live path: detect source screen resolution for exact coordinate
		// scaling and open one persistent xdotool input session when in control mode.
		if deskOpener, ok := s.mediaDriver.(composable.SlotDesktopInputSessionOpener); ok {
			if sw, sh, qErr := deskOpener.QuerySlotDisplaySize(peerCtx, consumed.Binding.SlotID, consumed.Binding.ResourceKind, videoOpts.Display); qErr == nil && sw > 0 && sh > 0 {
				sourceWidth, sourceHeight = sw, sh
				negotiatedW, negotiatedH = composable.FitVideoDimensions(sourceWidth, sourceHeight, videoOpts.Width, videoOpts.Height)
				videoOpts.Width = negotiatedW
				videoOpts.Height = negotiatedH
				negotiatedMedia.Width = negotiatedW
				negotiatedMedia.Height = negotiatedH
			}
		}
		if sourceWidth <= 0 || sourceHeight <= 0 {
			sourceWidth, sourceHeight = negotiatedW, negotiatedH
		}

		// Open the container VP8 IVF stream on demand (zero-resident when no viewer
		// is connected; immediately killed on teardown).
		st, openErr := s.mediaDriver.OpenSlotVideoStream(peerCtx, consumed.Binding.SlotID, consumed.Binding.ResourceKind, videoOpts)
		if openErr != nil {
			teardown("video stream open failed")
			http.Error(w, "failed to start live video stream", http.StatusBadGateway)
			return
		}
		openedStream = st

		if consumed.AccessMode == composable.AccessModeControl {
			if deskOpener, ok := s.mediaDriver.(composable.SlotDesktopInputSessionOpener); ok {
				if inSess, inErr := deskOpener.OpenSlotDesktopInputSession(peerCtx, consumed.Binding.SlotID, consumed.Binding.ResourceKind, videoOpts.Display); inErr == nil {
					activeDeskIn = inSess
				}
			}
		}
	}

	streamMu.Lock()
	if peerCtx.Err() != nil {
		streamMu.Unlock()
		if activeDeskIn != nil {
			_ = activeDeskIn.Close()
		}
		if activeBrowser != nil {
			_ = activeBrowser.Close()
		} else if openedStream != nil {
			_ = openedStream.Close()
		}
		teardown("cancelled")
		http.Error(w, "connection revoked", http.StatusForbidden)
		return
	}
	if activeBrowser != nil {
		browserLiveSession = activeBrowser
	} else {
		videoStream = openedStream
		desktopInputSession = activeDeskIn
	}
	streamMu.Unlock()

	scope := ControlScope{
		TenantID:            consumed.Binding.TenantID,
		WorkspaceID:         consumed.Binding.WorkspaceID,
		WorkspaceGeneration: consumed.Binding.WorkspaceGeneration,
		Capability:          consumed.Binding.Capability,
		SlotID:              consumed.Binding.SlotID,
		SlotGeneration:      consumed.Binding.SlotGeneration,
	}

	// Wire Control DataChannel with synchronous zero-TOCTOU ControlLease fencing.
	// Accept at most one control DataChannel per PeerConnection so a client
	// cannot open parallel channels with independent lastSeq counters.
	var controlDCAccepted atomic.Bool
	pc.OnDataChannel(func(dc *webrtc.DataChannel) {
		if consumed.AccessMode != composable.AccessModeControl || dc.Label() != controlLabel || !controlDCAccepted.CompareAndSwap(false, true) {
			_ = dc.Close()
			return
		}
		var (
			seqMu   sync.Mutex
			lastSeq int64
		)
		dc.OnMessage(func(msg webrtc.DataChannelMessage) {
			if !msg.IsString || len(msg.Data) > maxWebRTCControlBytes {
				teardown("invalid control message")
				return
			}
			var env webrtcControlEnvelopeDTO
			if err := decodeStrictJSONBytes(msg.Data, &env); err != nil || env.Sequence < 1 {
				teardown("malformed control envelope")
				return
			}
			seqMu.Lock()
			if env.Sequence <= lastSeq {
				seqMu.Unlock()
				teardown("non-monotonic control sequence")
				return
			}
			lastSeq = env.Sequence
			seqMu.Unlock()

			switch env.Type {
			case "stream.resync":
				if !s.authority.VerifyControlActive(scope, consumed.ControlLeaseID, consumed.ControlFence) {
					teardown("control lease expired or superseded")
					return
				}
				if activeBrowser != nil {
					_ = activeBrowser.RequestResync(peerCtx)
				}
				sendControlAck(dc, env.Sequence, true, "")
			case "input":
				var act webrtcInputActionDTO
				if err := decodeStrictJSONBytes(env.Action, &act); err != nil {
					sendControlAck(dc, env.Sequence, false, "invalid input action")
					return
				}
				curSrcW, curSrcH := sourceWidth, sourceHeight
				if activeBrowser != nil {
					if bw, bh := activeBrowser.SourceSize(); bw > 0 && bh > 0 {
						curSrcW, curSrcH = bw, bh
					}
				}
				mappedAction, mapErr := buildMappedInputAction(act, negotiatedW, negotiatedH, curSrcW, curSrcH)
				if mapErr != nil {
					sendControlAck(dc, env.Sequence, false, "invalid input action")
					return
				}
				dErr := s.authority.ExecuteFencedControl(scope, consumed.ControlLeaseID, consumed.ControlFence, func() error {
					if activeBrowser != nil {
						return activeBrowser.DispatchInput(peerCtx, mappedAction)
					}
					if activeDeskIn != nil {
						return activeDeskIn.Dispatch(peerCtx, mappedAction)
					}
					return s.mediaDriver.DispatchSlotDesktopInput(
						peerCtx,
						consumed.Binding.SlotID,
						consumed.Binding.ResourceKind,
						videoOpts.Display,
						mappedAction,
					)
				})
				if errors.Is(dErr, ErrControlStale) {
					teardown("control lease expired or superseded")
					return
				}
				if dErr != nil {
					sendControlAck(dc, env.Sequence, false, "input dispatch failed")
					return
				}
				s.authority.verifier.TouchSlotActivity(consumed.Binding.TenantID, consumed.Binding.WorkspaceID, consumed.Binding.Capability)
				sendControlAck(dc, env.Sequence, true, "")
			default:
				teardown("unknown control message type")
			}
		})
	})

	// Monitor PeerConnection lifecycle & enforce connect timeout / disconnect grace.
	connectedCh := make(chan struct{}, 1)
	pc.OnConnectionStateChange(func(state webrtc.PeerConnectionState) {
		switch state {
		case webrtc.PeerConnectionStateConnected:
			discMu.Lock()
			if discTimer != nil {
				discTimer.Stop()
				discTimer = nil
			}
			discMu.Unlock()
			select {
			case connectedCh <- struct{}{}:
			default:
			}
			if activeBrowser != nil {
				go func() { _ = activeBrowser.RequestResync(peerCtx) }()
			}
		case webrtc.PeerConnectionStateDisconnected:
			discMu.Lock()
			if discTimer == nil {
				discTimer = time.AfterFunc(webrtcDisconnectGrace, func() {
					if pc.ConnectionState() != webrtc.PeerConnectionStateConnected {
						teardown("peer disconnected")
					}
				})
			}
			discMu.Unlock()
		case webrtc.PeerConnectionStateFailed, webrtc.PeerConnectionStateClosed:
			teardown("peer closed")
		}
	})

	// Launch VP8 IVF -> WebRTC RTP sample pump.
	go func() {
		defer teardown("video stream ended")
		pumpIVFVideoToTrack(peerCtx, openedStream, videoTrack, videoOpts.MaxFPS)
	}()

	// Launch authority, connect-timeout, and ControlLease expiry watchdog.
	go func() {
		connectTimer := time.NewTimer(webrtcConnectTimeout)
		defer connectTimer.Stop()
		ticker := time.NewTicker(webrtcAuthorityPollPeriod)
		defer ticker.Stop()
		connected := false
		for {
			select {
			case <-peerCtx.Done():
				return
			case <-connectedCh:
				connected = true
				connectTimer.Stop()
			case <-connectTimer.C:
				if !connected {
					teardown("webrtc connect timeout")
					return
				}
			case <-ticker.C:
				if !s.authority.IsConnectionActive(consumed.ConnectionID) {
					teardown("connection revoked")
					return
				}
				if _, vErr := s.authority.verifier.VerifyLiveSlot(
					peerCtx,
					scope.TenantID,
					scope.WorkspaceID,
					scope.WorkspaceGeneration,
					scope.Capability,
					scope.SlotID,
					scope.SlotGeneration,
				); vErr != nil {
					teardown("slot unavailable or generation changed")
					return
				}
				if consumed.AccessMode == composable.AccessModeControl &&
					!s.authority.VerifyControlActive(scope, consumed.ControlLeaseID, consumed.ControlFence) {
					teardown("control lease expired or superseded")
					return
				}
			}
		}
	}()

	s.authority.verifier.TouchSlotActivity(consumed.Binding.TenantID, consumed.Binding.WorkspaceID, consumed.Binding.Capability)

	localDesc := pc.LocalDescription()
	if localDesc == nil {
		teardown("missing local description")
		http.Error(w, "failed to gather local SDP", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if protocol == ProtocolDesktop {
		_ = json.NewEncoder(w).Encode(desktopSignalResponseDTO{
			Answer:          webrtcDescriptionDTO{Type: localDesc.Type.String(), SDP: localDesc.SDP},
			ConnectionID:    consumed.ConnectionID,
			AccessMode:      string(consumed.AccessMode),
			Media:           negotiatedMedia,
			SourceWidth:     sourceWidth,
			SourceHeight:    sourceHeight,
			CoordinateSpace: composable.CoordinateSpaceVideo,
			RecordingMode:   "disabled",
		})
	} else {
		_ = json.NewEncoder(w).Encode(browserSignalResponseDTO{
			Answer:          webrtcDescriptionDTO{Type: localDesc.Type.String(), SDP: localDesc.SDP},
			ConnectionID:    consumed.ConnectionID,
			AccessMode:      string(consumed.AccessMode),
			Video:           negotiatedVideo,
			SourceWidth:     sourceWidth,
			SourceHeight:    sourceHeight,
			CoordinateSpace: composable.CoordinateSpaceVideo,
			RecordingMode:   "disabled",
		})
	}
}

func buildMappedInputAction(act webrtcInputActionDTO, videoW, videoH, sourceW, sourceH int) (composable.SlotLiveInputAction, error) {
	out := composable.SlotLiveInputAction{
		Kind:            act.Kind,
		Event:           act.Event,
		Button:          act.Button,
		DeltaX:          act.DeltaX,
		DeltaY:          act.DeltaY,
		Key:             act.Key,
		Modifiers:       act.Modifiers,
		Text:            act.Text,
		CoordinateSpace: act.CoordinateSpace,
	}
	switch act.Kind {
	case "pointer":
		if act.X == nil || act.Y == nil {
			return composable.SlotLiveInputAction{}, composable.ErrInvalidLiveInput
		}
		mx, my, err := composable.MapLiveInputCoordinates(*act.X, *act.Y, act.CoordinateSpace, videoW, videoH, sourceW, sourceH)
		if err != nil {
			return composable.SlotLiveInputAction{}, err
		}
		out.HasCoords = true
		out.X = mx
		out.Y = my
	case "wheel":
		if (act.X == nil) != (act.Y == nil) {
			return composable.SlotLiveInputAction{}, composable.ErrInvalidLiveInput
		}
		if act.X != nil && act.Y != nil {
			mx, my, err := composable.MapLiveInputCoordinates(*act.X, *act.Y, act.CoordinateSpace, videoW, videoH, sourceW, sourceH)
			if err != nil {
				return composable.SlotLiveInputAction{}, err
			}
			out.HasCoords = true
			out.X = mx
			out.Y = my
		}
	case "keyboard", "text":
		// No coordinate mapping required.
	default:
		return composable.SlotLiveInputAction{}, composable.ErrInvalidLiveInput
	}
	return out, nil
}

func pumpIVFVideoToTrack(ctx context.Context, src io.Reader, track *webrtc.TrackLocalStaticSample, fallbackFPS int) {
	ivf, header, err := ivfreader.NewWith(src)
	if err != nil {
		return
	}
	frameDuration := time.Second / time.Duration(max(1, fallbackFPS))
	if header != nil && header.TimebaseNumerator > 0 && header.TimebaseDenominator > 0 {
		d := time.Duration(float64(time.Second) * float64(header.TimebaseNumerator) / float64(header.TimebaseDenominator))
		if d >= 5*time.Millisecond && d <= time.Second {
			frameDuration = d
		}
	}
	for {
		if ctx.Err() != nil {
			return
		}
		frame, _, err := ivf.ParseNextFrame()
		if err != nil {
			return
		}
		if len(frame) == 0 {
			continue
		}
		if err := track.WriteSample(media.Sample{
			Data:     frame,
			Duration: frameDuration,
		}); err != nil {
			return
		}
	}
}

func sendControlAck(dc *webrtc.DataChannel, seq int64, ok bool, text string) {
	if dc == nil {
		return
	}
	raw, err := json.Marshal(webrtcControlAckDTO{
		Type:     "ack",
		Sequence: seq,
		OK:       ok,
		Text:     text,
	})
	if err != nil {
		return
	}
	_ = dc.SendText(string(raw))
}

func extractAuthTicket(values []string) (string, bool) {
	if len(values) != 1 || !strings.HasPrefix(values[0], "Ticket ") {
		return "", false
	}
	tok := strings.TrimPrefix(values[0], "Ticket ")
	if len(tok) < 32 || len(tok) > 512 || strings.ContainsAny(tok, " \t\r\n,") {
		return "", false
	}
	return tok, true
}

func decodeStrictJSONBytes(raw []byte, dst any) error {
	if len(bytes.TrimSpace(raw)) == 0 {
		return errors.New("empty json")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var trailing any
	if !errors.Is(dec.Decode(&trailing), io.EOF) {
		return errors.New("trailing json")
	}
	return nil
}

func (s *Server) normalizeLiveVideoOpts(w, h, fps, bitrate int) composable.SlotVideoOptions {
	if w <= 0 {
		w = 1280
	}
	if h <= 0 {
		h = 720
	}
	if fps <= 0 {
		fps = 15
	}
	if bitrate <= 0 {
		bitrate = 1200
	}
	w = max(320, min(w, 1920)) &^ 1
	h = max(240, min(h, 1080)) &^ 1
	fps = max(5, min(fps, 30))
	if limit := s.cfg.WebRTCMaxFPS; limit >= 5 {
		fps = min(fps, limit)
	}
	bitrate = max(200, min(bitrate, 4000))
	return composable.SlotVideoOptions{
		Width:          w,
		Height:         h,
		MaxFPS:         fps,
		MaxBitrateKbps: bitrate,
	}
}
