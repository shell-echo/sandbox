package composable

import (
	"errors"
	"testing"
)

func TestFitVideoDimensionsAndCoordinateMapping(t *testing.T) {
	// 1920x1080 source fitted into 1280x720 -> exact 1280x720.
	w, h := FitVideoDimensions(1920, 1080, 1280, 720)
	if w != 1280 || h != 720 {
		t.Fatalf("FitVideoDimensions(1920,1080,1280,720) = (%d,%d), want (1280,720)", w, h)
	}
	// 1920x1080 (16:9) fitted into 1024x768 (4:3) -> exact aspect-preserving 1024x576.
	w, h = FitVideoDimensions(1920, 1080, 1024, 768)
	if w != 1024 || h != 576 {
		t.Fatalf("FitVideoDimensions(1920,1080,1024,768) = (%d,%d), want (1024,576)", w, h)
	}
	// Never upscale a 1280x720 source when client asks for 1920x1080.
	w, h = FitVideoDimensions(1280, 720, 1920, 1080)
	if w != 1280 || h != 720 {
		t.Fatalf("FitVideoDimensions(1280,720,1920,1080) = (%d,%d), want (1280,720)", w, h)
	}

	// Default video coordinate space scales 1280x720 center -> 1920x1080 center.
	mx, my, err := MapLiveInputCoordinates(640, 360, "", 1280, 720, 1920, 1080)
	if err != nil || mx != 960 || my != 540 {
		t.Fatalf("MapLiveInputCoordinates center = (%d,%d,%v), want (960,540,nil)", mx, my, err)
	}

	// Explicit source coordinate space passes 1920x1080 pixels directly.
	mx, my, err = MapLiveInputCoordinates(1800, 1000, CoordinateSpaceSource, 1280, 720, 1920, 1080)
	if err != nil || mx != 1800 || my != 1000 {
		t.Fatalf("MapLiveInputCoordinates source = (%d,%d,%v), want (1800,1000,nil)", mx, my, err)
	}

	// Out-of-bounds video coordinates must fail closed.
	if _, _, err := MapLiveInputCoordinates(1400, 360, CoordinateSpaceVideo, 1280, 720, 1920, 1080); !errors.Is(err, ErrInvalidLiveInput) {
		t.Fatalf("expected ErrInvalidLiveInput for video X out of bounds, got %v", err)
	}
	if _, _, err := MapLiveInputCoordinates(-1, 10, CoordinateSpaceVideo, 1280, 720, 1920, 1080); !errors.Is(err, ErrInvalidLiveInput) {
		t.Fatalf("expected ErrInvalidLiveInput for negative coordinate, got %v", err)
	}
	if _, _, err := MapLiveInputCoordinates(2000, 500, CoordinateSpaceSource, 1280, 720, 1920, 1080); !errors.Is(err, ErrInvalidLiveInput) {
		t.Fatalf("expected ErrInvalidLiveInput for source X out of bounds, got %v", err)
	}
	if _, _, err := MapLiveInputCoordinates(10, 10, "normalized", 1280, 720, 1920, 1080); !errors.Is(err, ErrInvalidLiveInput) {
		t.Fatalf("expected ErrInvalidLiveInput for unsupported coordinate_space, got %v", err)
	}
}
