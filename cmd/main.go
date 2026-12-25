package main

import (
	"context"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/sathwikshetty33/hydranet/core/config"
	"github.com/sathwikshetty33/hydranet/core/detection"
	"github.com/sathwikshetty33/hydranet/core/telemetry"
)

func main() {

	ctx, stop := signal.NotifyContext(
		context.Background(),
		os.Interrupt,
		syscall.SIGTERM,
	)
	defer stop()

	hydranetAgent, err := config.NewHydranetAgent()
	if err != nil {
		log.Fatalf("Error while confuguring the agent: %v", err)
	}

	// EXPORT_DIR enables writing every collected event as JSON lines,
	// used to build detection datasets.
	var exporter *telemetry.JSONLExporter
	if dir := os.Getenv("EXPORT_DIR"); dir != "" {
		exporter, err = telemetry.NewJSONLExporter(dir, os.Getenv("NODENAME"), 0)
		if err != nil {
			log.Fatalf("Error while creating event exporter: %v", err)
		}
		defer func() {
			if err := exporter.Close(); err != nil {
				log.Printf("Error while closing event exporter: %v", err)
			}
		}()
		log.Printf("Exporting telemetry events to %s", dir)
	}
	logEvents := strings.EqualFold(os.Getenv("LOG_EVENTS"), "true")

	// DETECTION_MODEL_DIR enables the behavioural detector; DETECTION_MODE
	// "enforce" lets it isolate Pods, the default "observe" only logs.
	detectionCfg, err := config.DetectionConfigFromEnv()
	if err != nil {
		log.Fatalf("Error in detection settings: %v", err)
	}
	var (
		detector  detection.Detector
		responder *detection.Responder
	)
	if detectionCfg.ModelDir != "" {
		profiles, loadErr := detection.LoadProfiles(detectionCfg.ModelDir, detectionCfg.AppsDir, detectionCfg.Lateness)
		if loadErr != nil {
			log.Fatalf("Error while loading the detection model: %v", loadErr)
		}
		detector = profiles
		responder = detection.NewResponder(detectionCfg.Mode, detectionCfg.LogAll,
			hydranetAgent.Isolator, hydranetAgent.KubeClient)
		log.Printf("Detection enabled: mode=%s, sequence model with %d event types from %s",
			detectionCfg.Mode, len(profiles.Base.Model.Vocab), detectionCfg.ModelDir)
		for namespace, engine := range profiles.Namespaces {
			log.Printf("Detection: namespace %s uses its own model with %d event types", namespace, len(engine.Model.Vocab))
		}
	}

	if err := hydranetAgent.TelemetryCollector.Start(ctx); err != nil {
		// TODO: Add a retry mechanism with exponential backoff here.
		log.Fatalf("Error while starting Telemetry collector: %v", err)
	}

	if err := hydranetAgent.Isolator.Start(ctx); err != nil {
		log.Fatalf("Error while starting Isollator: %v", err)
	}

	if responder != nil {
		responder.Start(ctx)
	}

	log.Println("HydraNet agent started successfully")

	flush := time.NewTicker(2 * time.Second)
	defer flush.Stop()

	for {
		select {
		case event, ok := <-hydranetAgent.TelemetryCollector.Events():
			if !ok {
				log.Println("Tetragon event stream closed")
				return
			}
			if exporter != nil {
				if err := exporter.Write(event); err != nil {
					log.Printf("Error while exporting event: %v", err)
				}
			}
			if logEvents {
				logEvent(event)
			}
			if detector != nil {
				for _, decision := range detector.Observe(event) {
					responder.Handle(decision)
				}
			}

		case now := <-flush.C:
			if detector != nil {
				for _, decision := range detector.Tick(now) {
					responder.Handle(decision)
				}
			}
			if exporter != nil {
				if err := exporter.Flush(); err != nil {
					log.Printf("Error while flushing exported events: %v", err)
				}
			}

		case <-ctx.Done():
			log.Println("Shutting down HydraNet agent...")
			return
		}
	}
}

func logEvent(event telemetry.Event) {
	log.Printf(
		"%s | Pod=%s/%s | Container=%s | InitTree=%t | Binary=%s | Parent=%s | File=%s | Dst=%s:%d(%s) | Fn=%s",
		event.EventType,
		event.PodNamespace,
		event.PodName,
		event.ContainerName,
		event.InInitTree,
		event.Binary,
		event.ParentBinary,
		event.FilePath,
		event.DstIP,
		event.DstPort,
		event.DestClass,
		event.Function,
	)
}
