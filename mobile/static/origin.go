package static

import "strings"

// origin separates the app's own code from the libraries it bundles. Rules
// report on app code; library code only counts where the app exposes it.
type origin uint8

const (
	originOther origin = iota // neither known library nor clearly the app's (often shrunk code)
	originApp
	originLib
)

func (o origin) String() string { return [...]string{"other", "app", "library"}[o] }

// libraries maps class-name prefixes to the library they belong to.
var libraries = []struct{ prefix, name string }{
	{"Landroid/", "Android support"}, {"Landroidx/", "AndroidX"}, {"Lkotlin/", "Kotlin"}, {"Lkotlinx/", "Kotlin"}, {"Ljava/", "Java"},
	{"Ljavax/", "Java"}, {"Lj$/", "Java desugaring"}, {"Ldalvik/", "Android"}, {"Lorg/intellij/", "JetBrains"}, {"Lorg/jetbrains/", "JetBrains"},
	{"Lcom/google/android/gms/", "Google Play services"}, {"Lcom/google/android/material/", "Material"}, {"Lcom/google/firebase/", "Firebase"},
	{"Lcom/google/android/exoplayer2/", "ExoPlayer"}, {"Lcom/google/android/play/", "Play Core"}, {"Lcom/google/ads/", "Google Ads"}, {"Lcom/google/", "Google"},
	{"Lcom/android/volley/", "Volley"}, {"Lcom/android/billingclient/", "Play Billing"}, {"Lcom/android/installreferrer/", "Install Referrer"},
	{"Lokhttp3/", "OkHttp"}, {"Lokio/", "Okio"}, {"Lretrofit2/", "Retrofit"}, {"Lcom/squareup/", "Square"}, {"Lcom/facebook/react/", "React Native"},
	{"Lcom/facebook/", "Facebook SDK"}, {"Lcom/bumptech/glide/", "Glide"}, {"Lcom/airbnb/", "Airbnb"}, {"Lio/reactivex/", "RxJava"}, {"Lrx/", "RxJava"},
	{"Lorg/reactivestreams/", "RxJava"}, {"Ldagger/", "Dagger"}, {"Lbutterknife/", "Butter Knife"}, {"Lorg/greenrobot/", "greenrobot"}, {"Lde/greenrobot/", "greenrobot"},
	{"Lcom/fasterxml/", "Jackson"}, {"Lorg/codehaus/", "Codehaus"}, {"Lorg/apache/", "Apache"}, {"Lorg/bouncycastle/", "Bouncy Castle"}, {"Lorg/spongycastle/", "Spongy Castle"},
	{"Lorg/conscrypt/", "Conscrypt"}, {"Lcom/lyft/", "Lyft"}, {"Lorg/slf4j/", "SLF4J"}, {"Lch/qos/logback/", "Logback"}, {"Lorg/json/", "org.json"}, {"Lorg/jsoup/", "jsoup"},
	{"Lorg/joda/", "Joda-Time"}, {"Lorg/threeten/", "ThreeTen"}, {"Lcom/jakewharton/", "Jake Wharton libraries"}, {"Ltimber/", "Timber"}, {"Lorg/koin/", "Koin"},
	{"Lio/ktor/", "Ktor"}, {"Lcoil/", "Coil"}, {"Lcoil3/", "Coil"}, {"Lio/coil/", "Coil"}, {"Lcom/nostra13/", "Universal Image Loader"}, {"Lcom/tencent/", "Tencent SDK"},
	{"Lcom/alibaba/", "Alibaba"}, {"Lcom/umeng/", "Umeng"}, {"Lcom/baidu/", "Baidu SDK"}, {"Lcom/huawei/", "Huawei SDK"}, {"Lcom/xiaomi/", "Xiaomi SDK"}, {"Lcom/amazonaws/", "AWS SDK"},
	{"Lcom/amazon/", "Amazon SDK"}, {"Lcom/microsoft/", "Microsoft SDK"}, {"Lcom/azure/", "Azure SDK"}, {"Lcom/adjust/", "Adjust"}, {"Lcom/appsflyer/", "AppsFlyer"}, {"Lcom/braze/", "Braze"},
	{"Lcom/appboy/", "Braze"}, {"Lcom/crashlytics/", "Crashlytics"}, {"Lio/fabric/", "Fabric"}, {"Lcom/onesignal/", "OneSignal"}, {"Lcom/mixpanel/", "Mixpanel"}, {"Lcom/segment/", "Segment"},
	{"Lcom/amplitude/", "Amplitude"}, {"Lio/branch/", "Branch"}, {"Lcom/urbanairship/", "Airship"}, {"Lcom/leanplum/", "Leanplum"}, {"Lio/sentry/", "Sentry"}, {"Lcom/bugsnag/", "Bugsnag"},
	{"Lcom/newrelic/", "New Relic"}, {"Lcom/datadog/", "Datadog"}, {"Lcom/instabug/", "Instabug"}, {"Lcom/stripe/", "Stripe"}, {"Lcom/braintreepayments/", "Braintree"}, {"Lcom/paypal/", "PayPal"},
	{"Lcom/razorpay/", "Razorpay"}, {"Lcom/unity3d/", "Unity"}, {"Lbitter/jnibridge/", "Unity"}, {"Lcom/ironsource/", "ironSource"}, {"Lcom/applovin/", "AppLovin"}, {"Lcom/vungle/", "Vungle"},
	{"Lcom/chartboost/", "Chartboost"}, {"Lcom/adcolony/", "AdColony"}, {"Lcom/inmobi/", "InMobi"}, {"Lcom/mopub/", "MoPub"}, {"Lcom/tapjoy/", "Tapjoy"}, {"Lcom/bytedance/", "Pangle"},
	{"Lcom/mbridge/", "Mintegral"}, {"Lcom/startapp/", "Start.io"}, {"Lcom/smaato/", "Smaato"}, {"Lcom/criteo/", "Criteo"}, {"Lcom/moat/", "Moat"}, {"Lcom/iab/omid/", "Open Measurement"},
	{"Lio/flutter/", "Flutter"}, {"Lorg/apache/cordova/", "Cordova"}, {"Lcom/getcapacitor/", "Capacitor"}, {"Lcom/swmansion/", "React Native"}, {"Lcom/reactnative", "React Native"}, {"Lcom/horcrux/", "React Native"},
	{"Lexpo/", "Expo"}, {"Lhost/exp/", "Expo"}, {"Lversioned/host/exp/", "Expo"}, {"Lcom/th3rdwave/", "React Native"}, {"Lcom/oblador/", "React Native"}, {"Lcom/learnium/", "React Native"},
	{"Lio/invertase/", "React Native Firebase"}, {"Lcom/dylanvann/", "React Native"}, {"Lmono/", "Xamarin"}, {"Lcrc64", "Xamarin"}, {"Lxamarin/", "Xamarin"},
	{"Lcom/journeyapps/", "ZXing Android"}, {"Lme/dm7/", "Barcode scanner"}, {"Lnet/sqlcipher/", "SQLCipher"}, {"Lnet/zetetic/", "SQLCipher"}, {"Lio/realm/", "Realm"}, {"Lorg/sqlite/", "SQLite"},
	{"Lcom/raizlabs/", "DBFlow"}, {"Lcom/j256/", "ORMLite"}, {"Lcom/googlecode/", "Google Code"}, {"Lorg/chromium/", "Chromium"}, {"Lorg/webrtc/", "WebRTC"}, {"Lorg/mozilla/geckoview/", "GeckoView"},
	{"Lio/grpc/", "gRPC"}, {"Lio/netty/", "Netty"}, {"Lio/opencensus/", "OpenCensus"}, {"Lio/opentelemetry/", "OpenTelemetry"}, {"Lio/perfmark/", "gRPC"}, {"Lcom/mapbox/", "Mapbox"}, {"Lorg/osmdroid/", "osmdroid"},
	{"Lorg/maplibre/", "MapLibre"}, {"Lcom/pubnub/", "PubNub"}, {"Lcom/pusher/", "Pusher"}, {"Lcom/twilio/", "Twilio"}, {"Lcom/zendesk/", "Zendesk"}, {"Lzendesk/", "Zendesk"}, {"Lio/intercom/", "Intercom"},
	{"Lcom/freshchat/", "Freshchat"}, {"Lcom/launchdarkly/", "LaunchDarkly"}, {"Lcom/optimizely/", "Optimizely"}, {"Lcom/auth0/", "Auth0"}, {"Lnet/openid/appauth/", "AppAuth"}, {"Lcom/okta/", "Okta"},
	{"Lcom/nimbusds/", "Nimbus JOSE"}, {"Lio/jsonwebtoken/", "JJWT"}, {"Lcom/scottyab/", "RootBeer"}, {"Lcom/github/", "GitHub library"}, {"Lcom/tbruyelle/", "RxPermissions"}, {"Lpub/devrel/", "EasyPermissions"},
	{"Lcom/yalantis/", "uCrop"}, {"Lcom/theartofdev/", "Image Cropper"}, {"Lcom/canhub/", "Image Cropper"}, {"Lcom/shockwave/", "PdfiumAndroid"}, {"Lde/hdodenhof/", "CircleImageView"}, {"Lpl/droidsonroids/", "GIF drawable"},
	{"Lcom/liulishuo/", "FileDownloader"}, {"Lcom/tonyodev/", "Fetch"}, {"Lnet/lingala/", "Zip4j"}, {"Lcom/jcraft/", "JSch"}, {"Lcom/sun/", "Java"}, {"Lsun/", "Java"}, {"Lorg/xmlpull/", "XmlPull"}, {"Lorg/kxml2/", "kXML"},
	{"Lorg/w3c/", "W3C"}, {"Lorg/xml/", "SAX"}, {"Lorg/hamcrest/", "Hamcrest"}, {"Ljunit/", "JUnit"}, {"Lorg/junit/", "JUnit"}, {"Lorg/mockito/", "Mockito"}, {"Lleakcanary/", "LeakCanary"}, {"Lshark/", "LeakCanary"},
	{"Lcom/pierfrancescosoffritti/", "YouTube Player"}, {"Lorg/tensorflow/", "TensorFlow"}, {"Lorg/pytorch/", "PyTorch"}, {"Lcom/arthenica/", "FFmpegKit"}, {"Lorg/videolan/libvlc/", "libVLC"},
	{"Lcom/salesforce/", "Salesforce SDK"}, {"Lcom/adobe/", "Adobe SDK"}, {"Lcom/clevertap/", "CleverTap"}, {"Lcom/moengage/", "MoEngage"}, {"Lcom/webengage/", "WebEngage"}, {"Lcom/singular/", "Singular"}, {"Lcom/kochava/", "Kochava"},
	{"Lcom/comscore/", "comScore"}, {"Lcom/snapchat/", "Snap Kit"}, {"Lcom/twitter/sdk/", "Twitter Kit"}, {"Lcom/linkedin/", "LinkedIn SDK"}, {"Lcom/kakao/sdk/", "Kakao SDK"}, {"Lcom/navercorp/nid/", "Naver login"},
	{"Lcom/linecorp/", "LINE SDK"}, {"Lcom/vk/", "VK SDK"}, {"Lcom/yandex/", "Yandex SDK"}, {"Lcom/my/tracker/", "MyTracker"}, {"Lcom/pspdfkit/", "PSPDFKit"}, {"Lcom/pdftron/", "PDFTron"}, {"Lcom/nineoldandroids/", "NineOldAndroids"},
	{"Lcom/mikepenz/", "Mike Penz libraries"}, {"Lcom/afollestad/", "Material Dialogs"}, {"Lcom/daimajia/", "Daimajia libraries"}, {"Lcom/hbb20/", "Country Code Picker"}, {"Luk/co/samuelwall/", "Material Tap Target"},
	{"Lcom/tom_roush/", "PdfBox"}, {"Lorg/commonmark/", "commonmark"}, {"Lio/noties/", "Markwon"}, {"Lcom/vladsch/", "flexmark"}, {"Lnet/engawapg/", "Compose libraries"}, {"Larrow/", "Arrow"}, {"Lcom/apollographql/", "Apollo"},
	{"Lcom/tinder/", "Tinder libraries"}, {"Lcom/hannesdorfmann/", "AdapterDelegates"}, {"Lcom/bluelinelabs/", "Conductor"}, {"Lcom/zhihu/", "Matisse"}, {"Lorg/unifiedpush/", "UnifiedPush"}, {"Lorg/matrix/rustcomponents/", "Matrix Rust SDK"},
	{"Luniffi/", "UniFFI bindings"}, {"Lcom/sun/jna/", "JNA"}, {"Lnet/java/dev/jna/", "JNA"}, {"Lorg/minidns/", "MiniDNS"}, {"Lcom/beust/", "JCommander"}, {"Lgroovy/", "Groovy"}, {"Lscala/", "Scala"}, {"Lclojure/", "Clojure"},
	{"Lorg/checkerframework/", "Checker"}, {"Lnet/sourceforge/", "SourceForge library"}, {"Lcom/drew/", "metadata-extractor"}, {"Lorg/simpleframework/", "Simple XML"}, {"Lme/leolin/", "ShortcutBadger"}, {"Lcom/thoughtworks/", "XStream"},
	{"Lcom/owncloud/android/lib/", "Nextcloud library"}, {"Lcom/nextcloud/android/sso/", "Nextcloud library"}, {"Lcom/typesafe/", "Typesafe"}, {"Lorg/eclipse/", "Eclipse"}, {"Lcom/neovisionaries/", "nv-websocket"}, {"Lio/socket/", "Socket.IO"},
	{"Lcom/trustwallet/", "Trust Wallet"}, {"Lorg/web3j/", "web3j"}, {"Lcom/lambdaworks/", "scrypt"}, {"Lorg/mindrot/", "jBCrypt"}, {"Lat/favre/", "bcrypt"}, {"Lcom/kizitonwose/", "Calendar"}, {"Lcom/prolificinteractive/", "Calendar"},
}

// genericSegments are second name segments shared by many publishers, where the
// app's own prefix needs three segments ("com.github.user").
var genericSegments = map[string]bool{"github": true, "gitlab": true, "google": true, "android": true, "example": true, "mycompany": true, "company": true,
	"app": true, "apps": true, "mobile": true, "co": true, "com": true, "org": true, "net": true, "gov": true, "ac": true, "facebook": true, "microsoft": true, "amazon": true,
	"squareup": true, "bitbucket": true, "sourceforge": true, "io": true, "dev": true}

// appPrefix derives the app's own class prefix from a dotted name.
func appPrefix(name string) string {
	seg := strings.Split(name, ".")
	n := 2
	if len(seg) > 2 && genericSegments[seg[1]] {
		n = 3
	}
	if len(seg) < n {
		n = len(seg)
	}
	if n == 0 || seg[0] == "" {
		return ""
	}
	return "L" + strings.Join(seg[:n], "/") + "/"
}

// longest prefixes first by first letter would be faster, but the lookup runs
// once per package, through the cache of originFinder.
func library(cls string) (string, bool) {
	best, name := 0, ""
	for _, l := range libraries {
		if len(l.prefix) > best && strings.HasPrefix(cls, l.prefix) {
			best, name = len(l.prefix), l.name
		}
	}
	return name, best > 0
}

type originFinder struct {
	app   []string
	cache map[string]origin
	names map[string]string
}

// newOriginFinder learns the app's prefixes from its package name, and from the
// classes named in the manifest, which are the app's when they are not a library's.
func newOriginFinder(m *manifest) *originFinder {
	f := &originFinder{cache: map[string]origin{}, names: map[string]string{}}
	add := func(p string) {
		if p != "" && strings.Count(p, "/") >= 2 {
			f.app = appendNew(f.app, p)
		}
	}
	if m == nil {
		return f
	}
	if p := appPrefix(m.pkg); p != "" {
		if _, lib := library(p + "x/"); lib { // an app by a library's publisher: use its full package
			p = "L" + strings.ReplaceAll(m.pkg, ".", "/") + "/"
		}
		add(p)
	}
	if n := m.app["name"]; strings.Contains(n, ".") {
		if _, lib := library(descriptor(n)); !lib {
			add(appPrefix(n))
		}
	}
	count := map[string]int{}
	for _, c := range m.comps {
		if n := c.class(); strings.Contains(n, ".") {
			if _, lib := library(descriptor(n)); !lib {
				count[appPrefix(n)]++
			}
		}
	}
	for p, n := range count {
		if n >= 3 { // several components from one unknown publisher: a module of the app
			add(p)
		}
	}
	return f
}

func (f *originFinder) of(cls string) (origin, string) {
	i := strings.LastIndexByte(cls, '/')
	pkg := cls
	if i > 0 {
		pkg = cls[:i+1]
	}
	if o, ok := f.cache[pkg]; ok {
		return o, f.names[pkg]
	}
	o, name := originOther, ""
	bestApp := 0
	for _, p := range f.app {
		if strings.HasPrefix(pkg, p) {
			bestApp = max(bestApp, len(p))
		}
	}
	if n, lib := library(pkg); lib {
		o, name = originLib, n
	}
	if bestApp > 0 {
		// The app's prefix wins unless a library lives below it (a more specific prefix).
		if o != originLib || !libBelow(pkg, bestApp) {
			o, name = originApp, ""
		}
	}
	f.cache[pkg], f.names[pkg] = o, name
	return o, name
}

func libBelow(pkg string, appLen int) bool {
	for _, l := range libraries {
		if len(l.prefix) > appLen && strings.HasPrefix(pkg, l.prefix) {
			return true
		}
	}
	return false
}
