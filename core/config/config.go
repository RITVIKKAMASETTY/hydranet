package config

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	ciliumv2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"github.com/sathwikshetty33/hydranet/core/detection"
	"github.com/sathwikshetty33/hydranet/core/isolator"
	"github.com/sathwikshetty33/hydranet/core/isolator/cilium"
	"github.com/sathwikshetty33/hydranet/core/telemetry"
)

type HydranetAgent struct {
	TelemetryCollector telemetry.TelemetryCollector
	Isolator           isolator.Isolator
	KubeClient         client.Client
}

func NewHydranetAgent() (*HydranetAgent, error) {
	collector, err := newTelemetryCollector()
	if err != nil {
		return nil, err
	}
	kubeClient, err := NewKubeClient()
	if err != nil {
		return nil, fmt.Errorf("initialize Kubernetes client: %w", err)
	}
	isolator, err := newIsolator(kubeClient)
	if err != nil {
		return nil, err
	}

	return &HydranetAgent{
		TelemetryCollector: collector,
		Isolator:           isolator,
		KubeClient:         kubeClient,
	}, nil
}

// DetectionConfig configures the behavioural detector (core/detection).
type DetectionConfig struct {
	ModelDir string         // DETECTION_MODEL_DIR; empty disables detection
	AppsDir  string         // DETECTION_APPS_DIR: fine-tuned models, one folder per namespace; may be empty
	Mode     detection.Mode // DETECTION_MODE: observe (default) or enforce
	Lateness time.Duration  // DETECTION_LATENESS: envelope only, wait for late events, default 1s
	LogAll   bool           // DETECTION_LOG=all logs every decision, not only alerts
}

// DetectionConfigFromEnv reads the detector settings.
func DetectionConfigFromEnv() (DetectionConfig, error) {
	cfg := DetectionConfig{ModelDir: strings.TrimSpace(os.Getenv("DETECTION_MODEL_DIR")), Lateness: 1 * time.Second}
	mode, err := detection.ParseMode(os.Getenv("DETECTION_MODE"))
	if err != nil {
		return cfg, err
	}
	cfg.Mode = mode
	cfg.AppsDir = strings.TrimSpace(os.Getenv("DETECTION_APPS_DIR"))
	if value := strings.TrimSpace(os.Getenv("DETECTION_LATENESS")); value != "" {
		if cfg.Lateness, err = time.ParseDuration(value); err != nil {
			return cfg, fmt.Errorf("DETECTION_LATENESS: %w", err)
		}
	}
	cfg.LogAll = strings.EqualFold(strings.TrimSpace(os.Getenv("DETECTION_LOG")), "all")
	return cfg, nil
}

func newTelemetryCollector() (telemetry.TelemetryCollector, error) {
	collector := strings.ToLower(
		strings.TrimSpace(os.Getenv("TELEMETRYCOLLECTOR")),
	)

	if collector == "" {
		collector = "tetragon"
		log.Printf("Using default Tetragon collector")
	} else {
		log.Printf("Using Telemetry collector: %v", collector)
	}

	switch collector {
	case "tetragon":
		socketPath := os.Getenv("SOCKETPATH")
		if socketPath == "" {
			socketPath = "/var/run/tetragon/tetragon.sock"
		}

		options, err := tetragonOptionsFromEnv()
		if err != nil {
			return nil, err
		}

		return telemetry.NewTetragonCollectorWithOptions(socketPath, options), nil

	default:
		return nil, fmt.Errorf(
			"unknown telemetry collector: %s", collector,
		)
	}
}

// tetragonOptionsFromEnv reads collector scope settings:
//
//	CLUSTER_CIDRS                  Pod and Service CIDRs, comma separated.
//	TELEMETRY_EXCLUDED_NAMESPACES  Namespaces to drop; defaults to EXCLUDED_NAMESPACES.
//	TELEMETRY_INCLUDE_HOST         "true" keeps events from non-Pod processes.
func tetragonOptionsFromEnv() (telemetry.TetragonOptions, error) {
	cidrs, err := telemetry.ParseCIDRList(os.Getenv("CLUSTER_CIDRS"))
	if err != nil {
		return telemetry.TetragonOptions{}, fmt.Errorf("CLUSTER_CIDRS: %w", err)
	}

	excluded := os.Getenv("TELEMETRY_EXCLUDED_NAMESPACES")
	if excluded == "" {
		excluded = os.Getenv("EXCLUDED_NAMESPACES")
	}

	return telemetry.TetragonOptions{
		Classifier:         telemetry.DestinationClassifier{ClusterCIDRs: cidrs},
		IncludeHost:        strings.EqualFold(os.Getenv("TELEMETRY_INCLUDE_HOST"), "true"),
		ExcludedNamespaces: splitList(excluded),
	}, nil
}

func splitList(value string) []string {
	var items []string
	for _, item := range strings.Split(value, ",") {
		if item = strings.TrimSpace(item); item != "" {
			items = append(items, item)
		}
	}
	return items
}

func NewKubeClient() (client.Client, error) {
	config, err := rest.InClusterConfig()

	if err != nil {
		kubeconfig := os.Getenv("KUBECONFIG")

		if kubeconfig == "" {
			home, homeErr := os.UserHomeDir()
			if homeErr != nil {
				return nil, fmt.Errorf("get home directory: %w", homeErr)
			}

			kubeconfig = filepath.Join(home, ".kube", "config")
		}

		config, err = clientcmd.BuildConfigFromFlags("", kubeconfig)
		if err != nil {
			return nil, fmt.Errorf("load Kubernetes configuration: %w", err)
		}
	}

	scheme := runtime.NewScheme()

	if err := corev1.AddToScheme(scheme); err != nil {
		return nil, fmt.Errorf("register core Kubernetes API: %w", err)
	}

	if err := ciliumv2.AddToScheme(scheme); err != nil {
		return nil, fmt.Errorf("register Cilium API: %w", err)
	}

	kubeClient, err := client.New(config, client.Options{
		Scheme: scheme,
	})
	if err != nil {
		return nil, fmt.Errorf("create Kubernetes client: %w", err)
	}

	return kubeClient, nil
}

func NewIsolator() (isolator.Isolator, error) {
	kubeClient, err := NewKubeClient()
	if err != nil {
		return nil, fmt.Errorf("initialize Kubernetes client: %w", err)
	}
	return newIsolator(kubeClient)
}

func newIsolator(kubeClient client.Client) (isolator.Isolator, error) {
	isolatorType := strings.ToLower(
		strings.TrimSpace(os.Getenv("ISOLATOR")),
	)

	if isolatorType == "" {
		isolatorType = "cilium"
	}
	switch isolatorType {
	case "cilium":
		return cilium.NewCiliumIsolator(
			kubeClient,
			cilium.Config{},
		)
	default:
		return nil, fmt.Errorf(
			"unsupported isolator type: %q",
			isolatorType,
		)
	}
}
