package device

import (
	"path/filepath"
	"runtime"
)

// The parts ARCANE downloads for the emulator and the static analyzer. Every
// file is pinned by URL, size and checksum: Google publishes SHA-1 for its SDK
// packages, everything else is pinned by SHA-256. Bumping a version means
// changing the pin here; setup then offers the new one.

const (
	sdkLicense = "android-sdk-license"
	// LicenseURL is where the operator reads what they accept.
	LicenseURL = "https://developer.android.com/studio/terms"

	googleRepo = "https://dl.google.com/android/repository/"
	temurin    = "https://github.com/adoptium/temurin21-binaries/releases/download/jdk-21.0.13.1%2B2/"
	frida      = "https://github.com/frida/frida/releases/download/16.7.19/"

	androidAPI = 30
	imageTag   = "google_apis" // has ARM translation, a browser and Play services, and still allows root
)

const (
	kindZip   = "zip"
	kindTarGz = "tar.gz"
	kindXZ    = "xz" // a single compressed file
)

type pin struct {
	URL      string
	Size     int64
	Sum      string // "sha1:…" or "sha256:…"
	Unpacked int64
	Kind     string
	Strip    int    // leading path elements to drop when unpacking
	Dest     string // folder below the data directory
	Check    string // file that must exist in Dest afterwards
}

type component struct {
	ID, Name, Version, License string
	Required                   bool
	Pins                       map[string]pin // by GOOS/GOARCH
}

func hostKey() string { return runtime.GOOS + "/" + runtime.GOARCH }

// guestABI is the CPU type of the device image: it must match the host to run
// at full speed.
func guestABI(host string) string {
	if host == "darwin/arm64" {
		return "arm64-v8a"
	}
	return "x86_64"
}

func imageDir(host string) string {
	return "sdk/system-images/android-30/" + imageTag + "/" + guestABI(host)
}

func emulatorPins() map[string]pin {
	p := func(file string, size int64, sum string, unpacked int64) pin {
		return pin{URL: googleRepo + file, Size: size, Sum: sum, Unpacked: unpacked, Kind: kindZip, Strip: 1, Dest: "sdk/emulator", Check: "emulator"}
	}
	win := p("emulator-windows_x64-16970787.zip", 456613348, "sha1:7599293267e61ce67423f87848ff8219da09258b", 1300<<20)
	win.Check = "emulator.exe"
	return map[string]pin{
		"windows/amd64": win,
		"linux/amd64":   p("emulator-linux_x64-16970787.zip", 350068887, "sha1:5f7314368fc6c05c937f6991bb4106214dc389e7", 1100<<20),
		"darwin/amd64":  p("emulator-darwin_x64-16970787.zip", 487638528, "sha1:8845fc2dd60325425e3013dd0ed2c50e0beb68c0", 1400<<20),
		"darwin/arm64":  p("emulator-darwin_aarch64-16970787.zip", 420629851, "sha1:3ec739595d44092e835f006d806dd380bc8d6dd7", 1300<<20),
	}
}

func platformToolsPins() map[string]pin {
	p := func(file string, size int64, sum string) pin {
		return pin{URL: googleRepo + file, Size: size, Sum: sum, Unpacked: 40 << 20, Kind: kindZip, Strip: 1, Dest: "sdk/platform-tools", Check: "adb"}
	}
	win := p("platform-tools_r37.0.3-win.zip", 8188601, "sha1:7fea85bc18d0480bc81d3603952d666f49496e5a")
	win.Check = "adb.exe"
	mac := p("platform-tools_r37.0.3-darwin.zip", 16597626, "sha1:d48920e2650321710b4d15d3acd9e277d59cd55b")
	return map[string]pin{
		"windows/amd64": win,
		"linux/amd64":   p("platform-tools_r37.0.3-linux.zip", 9571024, "sha1:e1579b288a7ae4e9bc28dedec6a154d78b3c04ed"),
		"darwin/amd64":  mac,
		"darwin/arm64":  mac,
	}
}

func imagePins() map[string]pin {
	x86 := pin{URL: googleRepo + "sys-img/google_apis/x86_64-30_r16.zip", Size: 1438186618, Sum: "sha1:6ae21030eaadc041078444d3798e4b399f3e787d",
		Unpacked: 3480 << 20, Kind: kindZip, Strip: 1, Dest: imageDir("linux/amd64"), Check: "system.img"}
	arm := pin{URL: googleRepo + "sys-img/google_apis/arm64-v8a-30_r16.zip", Size: 1244324730, Sum: "sha1:0e66987d6b4db2e278af83d453ce5d74a7e6ced3",
		Unpacked: 3300 << 20, Kind: kindZip, Strip: 1, Dest: imageDir("darwin/arm64"), Check: "system.img"}
	return map[string]pin{"windows/amd64": x86, "linux/amd64": x86, "darwin/amd64": x86, "darwin/arm64": arm}
}

func fridaPins() map[string]pin {
	x86 := pin{URL: frida + "frida-inject-16.7.19-android-x86_64.xz", Size: 32724076, Sum: "sha256:5067656da28620d7016ff63b9149c75e9f08ffcc1fcf393d5adce9b4adf52026",
		Unpacked: 120 << 20, Kind: kindXZ, Dest: "tools/frida", Check: "frida-inject"}
	arm := pin{URL: frida + "frida-inject-16.7.19-android-arm64.xz", Size: 15901872, Sum: "sha256:fba7b529de7c25915f308d40a51e13da843580e1f5f8e139d2e1cda2597fa637",
		Unpacked: 60 << 20, Kind: kindXZ, Dest: "tools/frida", Check: "frida-inject"}
	return map[string]pin{"windows/amd64": x86, "linux/amd64": x86, "darwin/amd64": x86, "darwin/arm64": arm}
}

func jrePins() map[string]pin {
	p := func(file string, size int64, sum string) pin {
		return pin{URL: temurin + file, Size: size, Sum: "sha256:" + sum, Unpacked: 170 << 20, Kind: kindTarGz, Strip: 1, Dest: "tools/jre", Check: "bin/java"}
	}
	win := p("OpenJDK21U-jre_x64_windows_hotspot_21.0.13.1_2.zip", 49108427, "e15ee1e54a5a3b38027a09cedfa87bc3348d7dd3ce50866dd3d9671d7fffc6c1")
	win.Kind, win.Check = kindZip, "bin/java.exe"
	macX := p("OpenJDK21U-jre_x64_mac_hotspot_21.0.13.1_2.tar.gz", 41907486, "10cee6ba4cd83fd4613a3f0bb3ef9dddd68c68d5f3ccfcc7e456707c9e1eafe0")
	macA := p("OpenJDK21U-jre_aarch64_mac_hotspot_21.0.13.1_2.tar.gz", 47946379, "848feb1906c7de79de4f8391636042193fbd46eff86e26299506c4656f62c260")
	macX.Check, macA.Check = "Contents/Home/bin/java", "Contents/Home/bin/java"
	return map[string]pin{
		"windows/amd64": win,
		"linux/amd64":   p("OpenJDK21U-jre_x64_linux_hotspot_21.0.13.1_2.tar.gz", 52190567, "18f44fab9065217f3ba61d0eef8a7b5f3c3713aa7293001b0d4ac10ede3850f0"),
		"darwin/amd64":  macX,
		"darwin/arm64":  macA,
	}
}

func jadxPins() map[string]pin {
	p := pin{URL: "https://github.com/skylot/jadx/releases/download/v1.5.7/jadx-1.5.7.zip", Size: 74766896,
		Sum: "sha256:1755e4242ade71a077438723689f404079592ec7764a3a0572f98fef94ebcbf3", Unpacked: 90 << 20, Kind: kindZip, Dest: "tools/jadx", Check: "lib/jadx-1.5.7-all.jar"}
	return map[string]pin{"windows/amd64": p, "linux/amd64": p, "darwin/amd64": p, "darwin/arm64": p}
}

// components lists the parts in the order they are installed.
var components = []component{
	{ID: "platform_tools", Name: "Android platform tools", Version: "37.0.3", License: sdkLicense, Required: true, Pins: platformToolsPins()},
	{ID: "emulator", Name: "Android emulator", Version: "37.3.10", License: sdkLicense, Required: true, Pins: emulatorPins()},
	{ID: "system_image", Name: "Android 11 device image (Google APIs)", Version: "30 r16", License: sdkLicense, Required: true, Pins: imagePins()},
	{ID: "frida", Name: "Frida (device side)", Version: "16.7.19", Pins: fridaPins()},
	{ID: "jre", Name: "Java runtime (Eclipse Temurin)", Version: "21.0.13.1+2", Pins: jrePins()},
	{ID: "jadx", Name: "jadx decompiler", Version: "1.5.7", Pins: jadxPins()},
}

// Tools are the managed programs other modules use. A path is empty while
// that part is not installed.
type Tools struct {
	Java        string // the java program
	JadxJar     string // run with: java -cp <JadxJar> jadx.cli.JadxCLI
	FridaInject string // device-side program, not for the host
}

// ToolPaths returns the managed tools below dir (<data dir>/mobile).
func ToolPaths(dir string) Tools {
	find := func(id string) string {
		for _, c := range components {
			if c.ID != id {
				continue
			}
			if p, ok := c.Pins[hostKey()]; ok && installed(dir, p) {
				return filepath.Join(dir, filepath.FromSlash(p.Dest), filepath.FromSlash(p.Check))
			}
		}
		return ""
	}
	return Tools{Java: find("jre"), JadxJar: find("jadx"), FridaInject: find("frida")}
}
