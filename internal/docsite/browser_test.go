package docsite

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

// A native WebDriver endpoint is optional. Neither Node nor Python is used.
// The same artifact is mounted twice to reproduce the actual Worker contract.
func TestDocumentationBrowser(t *testing.T) {
	driver := os.Getenv("BIFROEST_DOCS_WEBDRIVER")
	if driver == "" {
		t.Skip("set BIFROEST_DOCS_WEBDRIVER to a local Firefox WebDriver endpoint")
	}
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	raw, published := releaseFixture(t, 2)
	release, err := ValidateRelease(raw, published, "v1.2.3-beta1")
	if err != nil {
		t.Fatal(err)
	}
	prefix := "/" + release.Version + "/"
	if err := BuildSite(t.Context(), root, directory, "https://bifroest.engity.org"+prefix, release); err != nil {
		t.Fatal(err)
	}
	prDirectory := t.TempDir()
	if err := BuildSite(t.Context(), root, prDirectory, "https://bifroest.engity.org/pr-42/", release); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	files := http.FileServer(http.Dir(directory))
	mux.Handle(prefix, http.StripPrefix(strings.TrimSuffix(prefix, "/"), files))
	mux.Handle("/v0.7.7/", http.StripPrefix("/v0.7.7", files))
	mux.Handle("/pr-42/", http.StripPrefix("/pr-42", http.FileServer(http.Dir(prDirectory))))
	mux.Handle("/", files)
	var releaseState, menuState, menuRequests, metadataRequests atomic.Int32
	releaseState.Store(1)
	menuState.Store(1)
	metadata := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		metadataRequests.Add(1)
		if releaseState.Load() == 0 {
			http.Error(w, "metadata unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"isLatest": releaseState.Load() == 1, "prerelease": releaseState.Load() == 2,
			"latest":   map[string]string{"title": "1.0.0", "path": "/"},
			"previous": "v0.7.7", "previousMajorMinor": "v0.7",
		})
	})
	mux.Handle("/release.json", metadata)
	mux.Handle(prefix+"release.json", metadata)
	mux.HandleFunc("/versions-v2.json", func(w http.ResponseWriter, _ *http.Request) {
		menuRequests.Add(1)
		if menuState.Load() == 0 {
			http.Error(w, "metadata unavailable", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if menuState.Load() == 2 {
			_ = json.NewEncoder(w).Encode([]any{map[string]any{
				"tag": "unsafe", "title": "Untrusted", "path": "//example.org/",
			}})
			return
		}
		_ = json.NewEncoder(w).Encode([]any{map[string]any{
			"tag": "v1.0.0", "title": "1.0.0", "path": "/", "aliases": []string{prefix}, "latest": true,
		}, map[string]any{
			"tag": "v0.7.7", "title": "0.7.7", "path": "/v0.7.7/",
		}})
	})
	server := httptest.NewServer(mux)
	defer server.Close()
	session := webdriver(t, driver, "POST", "/session", map[string]any{
		"capabilities": map[string]any{"alwaysMatch": map[string]any{
			"browserName":        "firefox",
			"moz:firefoxOptions": map[string]any{"args": []string{"-headless"}},
		}},
	}).(map[string]any)["sessionId"].(string)
	defer webdriver(t, driver, "DELETE", "/session/"+session, nil)
	base := "/session/" + session
	evaluate := func(script string, args ...any) any {
		if args == nil {
			args = []any{}
		}
		return webdriver(t, driver, "POST", base+"/execute/sync", map[string]any{"script": script, "args": args})
	}
	editionIconsAligned := func(table string) bool {
		return evaluate(`const table=Array.from(document.querySelectorAll(arguments[0])).find(t=>t.checkVisibility());
if(!table)return false;
const cells=Array.from(table.querySelectorAll('td > .distribution-editions'));
const centered=(a,b)=>Math.abs(a.left+a.width/2-b.left-b.width/2)<0.5;
return cells.length>0 && cells.every(group=>{
 const [generic,separator,extended]=group.children;
 const divider=separator.getBoundingClientRect();
 return separator.dataset.icon==='separator.svg' && centered(divider,group.parentElement.getBoundingClientRect()) &&
 [generic,extended].every(edition=>{
  const box=edition.getBoundingClientRect();
  const icons=Array.from(edition.querySelectorAll('svg'),icon=>icon.getBoundingClientRect());
  return icons.length>0 && icons.every(icon=>Math.abs(icon.top+icon.height/2-divider.top-divider.height/2)<0.5) &&
  icons[0].left>=box.left-0.5 && icons.at(-1).right<=box.right+0.5;
 });
});`, table) == true
	}
	// Use the browser's own event loop to wait for an observable condition.
	wait := func(expression string) any {
		return webdriver(t, driver, "POST", base+"/execute/async", map[string]any{
			"script": `const done=arguments[arguments.length-1];const end=performance.now()+8000;
const check=()=>{try{const value=(` + expression + `);if(value){done(value);return;}}catch(e){}
if(performance.now()>end){done({timeout:true,html:document.body.innerText.slice(-2000)});return;}
requestAnimationFrame(check);};check();`,
			"args": []any{},
		})
	}
	navigate := func(path string) {
		webdriver(t, driver, "POST", base+"/url", map[string]string{"url": server.URL + path})
	}
	element := func(selector string) string {
		return webdriver(t, driver, "POST", base+"/element", map[string]string{
			"using": "css selector", "value": selector,
		}).(map[string]any)["element-6066-11e4-a52e-4f735466cecf"].(string)
	}
	click := func(selector string) {
		webdriver(t, driver, "POST", base+"/element/"+element(selector)+"/click", map[string]any{})
	}
	checkHomeActions := func(t *testing.T) {
		t.Helper()
		evaluate(`scrollTo({top:document.documentElement.scrollHeight,behavior:'instant'});return true;`)
		const toggle = ".bifroest-home-tools [data-td-page-actions-toggle]"
		click(toggle)
		if result := wait(`(()=>{const toggle=document.querySelector('.bifroest-home-tools [data-td-page-actions-toggle]');
const menu=document.getElementById(toggle.getAttribute('aria-controls'));
return toggle.getAttribute('aria-expanded')==='true' &&
menu.getBoundingClientRect().bottom<=toggle.getBoundingClientRect().top &&
Array.from(menu.querySelectorAll('a')).every(link=>{
const rect=link.getBoundingClientRect();
return link.contains(document.elementFromPoint(rect.x+rect.width/2,rect.y+rect.height/2));});})()`); result != true {
			t.Fatalf("home Actions menu is clipped or covered at the bottom of the landing: %v", result)
		}
		webdriver(t, driver, "POST", base+"/element/"+element(toggle)+"/value", map[string]string{"text": "\ue015"})
		if evaluate(`return document.activeElement.matches('#td-page-actions-menu [data-bifroest-view-source]');`) != true {
			t.Fatal("home View source is not keyboard reachable from Actions")
		}
		webdriver(t, driver, "POST", base+"/element/"+element("#td-page-actions-menu [data-bifroest-view-source]")+"/value", map[string]string{"text": "\ue00c"})
		if evaluate(`return document.activeElement.matches('[data-td-page-actions-toggle][aria-expanded="false"]');`) != true {
			t.Fatal("home Actions did not restore focus after Escape")
		}
	}
	checkWordmark := func(t *testing.T, mode string) {
		t.Helper()
		evaluate(`document.documentElement.setAttribute('data-bs-theme',arguments[0]);return true;`, mode)
		if result := wait(`Array.from(document.querySelectorAll('.td-nav-wordmark,.td-shell-brand-logo--wordmark')).every(image =>
image.complete && image.naturalWidth>0 && image.src.endsWith('#wordmark-` + mode + `') &&
new URL(image.src).searchParams.get('brand')===document.querySelector('[data-bifroest-brand-version]').dataset.bifroestBrandVersion)`); result != true {
			t.Fatalf("%s SVG wordmark did not load: %v", mode, result)
		}
		// Rasterize the actual local image: checking a CSS attribute alone
		// would miss an unsupported view, invisible lettering or a recolored lock.
		pixels := evaluate(`const image=document.querySelector('.td-shell-brand-logo--wordmark');
const canvas=document.createElement('canvas');canvas.width=606;canvas.height=93;
const context=canvas.getContext('2d');context.drawImage(image,0,0,606,93);
const pixels=context.getImageData(0,0,606,93).data;let white=0,dark=0,gold=0;
const e={top:93,bottom:0},capitalB={top:93,bottom:0},letterR={top:93,bottom:0};
for(let i=0;i<pixels.length;i+=4){if(pixels[i+3]<220)continue;const [r,g,b]=pixels.slice(i,i+3);
const x=(i/4)%606,y=Math.floor(i/4/606),letter=x<36?e:(x>=320&&x<369?capitalB:(x>=439&&x<467?letterR:null));
if(letter){letter.top=Math.min(letter.top,y);letter.bottom=Math.max(letter.bottom,y);}
if(r>230&&g>230&&b>230)white++;else if(r<80&&g<100&&b<110)dark++;
else if(r>220&&g>140&&g<220&&b<60){if(x>=319)return {misplacedGold:true};gold++;}}
return {white,dark,gold,e,b:capitalB,r:letterR};`).(map[string]any)
		if pixels["misplacedGold"] == true {
			t.Fatal("Engity's gold lock is not to the left of Bifröst")
		}
		if pixels["gold"].(float64) < 50 ||
			mode == "dark" && (pixels["white"].(float64) < 1000 || pixels["dark"].(float64) > 100) ||
			mode == "light" && (pixels["dark"].(float64) < 1000 || pixels["white"].(float64) > 100) {
			t.Fatalf("%s: original SVG lettering/lock colors damaged: %v", mode, pixels)
		}
		// Engity's capitals now match Bifröst's lower-case r/x-height,
		// not the taller B. Baselines stay aligned; the gold lock protrudes.
		for _, letter := range []string{"e", "b", "r"} {
			bounds := pixels[letter].(map[string]any)
			minimum, maximum := float64(29), float64(31)
			if letter == "b" {
				minimum, maximum = 12, 14
			}
			if bounds["top"].(float64) < minimum || bounds["top"].(float64) > maximum ||
				bounds["bottom"].(float64) < 78 || bounds["bottom"].(float64) > 80 {
				t.Fatalf("%s does not preserve the intended Engity/x-height and shared baseline: %v", letter, pixels)
			}
		}
		if evaluate(`return Array.from(document.querySelectorAll('.td-nav-wordmark,.td-shell-brand-logo--wordmark')).every(image=>{
const rect=image.getBoundingClientRect(),icon=image.previousElementSibling.getBoundingClientRect();
return Math.abs(rect.height-icon.height)<0.01 && Math.abs(rect.y-icon.y)<0.01 &&
Math.abs(rect.width/rect.height-3030/464)<0.01;});`) != true {
			t.Fatal("single-line wordmark does not match the adjacent icon's height and alignment")
		}
	}
	webdriver(t, driver, "POST", base+"/window/rect", map[string]int{"width": 1600, "height": 1000})
	for _, mount := range []string{"/", prefix} {
		t.Run(mount, func(t *testing.T) {
			navigate(mount + "reference/environment/docker/")
			state := evaluate(`return {engine:!!window.OinkSearchEngine,palette:!!window.OinkCommandPalette?.instance,
 css:['fontawesome','main'].every(name=>Array.from(document.querySelectorAll('link[rel=stylesheet]')).some(link=>
 !!link.sheet && !!link.integrity && new URL(link.href).pathname.startsWith(arguments[0]+'css/'+name+'.min.'))) &&
 !!document.querySelector('style#bifroest-project-styles')?.sheet &&
 document.querySelectorAll('link[rel=stylesheet]').length===2,
 canonical:document.querySelector('link[rel="canonical"]')?.href==='https://bifroest.engity.org/reference/environment/docker/',
 home:window.OinkActions.home()===location.origin+arguments[0],
 toc:!!document.querySelector('#TableOfContents a[href="#property-loginAllowed"]')};`, mount).(map[string]any)
			for key, value := range state {
				if value != true {
					t.Fatalf("%s not ready: %v", key, state)
				}
			}
			if evaluate(`return document.documentElement.dataset.tdPreset==='slate' &&
document.documentElement.dataset.tdSitePreset==='slate' &&
document.documentElement.dataset.tdTypography==='technical' &&
getComputedStyle(document.body).fontFamily.includes('Inter') &&
!document.querySelector('.bifroest-versions');`) != true {
				t.Fatal("native Slate preset/typography or menu replacement failed")
			}
			checkWordmark(t, "dark")
			checkWordmark(t, "light")
			navigate(mount)
			checkHomeActions(t)
			if label := webdriver(t, driver, "GET", base+"/element/"+element("#bifroest-home-title")+"/computedlabel", nil); label != "Engity's Bifröst" {
				t.Fatalf("landing H1 has the wrong accessible name: %v", label)
			}
			if evaluate(`const heading=document.querySelector('#bifroest-home-title');
const art=document.querySelector('.bifroest-home-wordmark svg');
return heading.textContent==="Engity's Bifröst" && heading.children.length===0 &&
heading.getBoundingClientRect().height<=1 && art.getAttribute('aria-hidden')==='true';`) != true {
				t.Fatal("landing H1 is not plain text visually replaced by the original decorative SVG")
			}
			for _, mode := range []struct{ name, fill string }{
				{"light", "rgb(37, 51, 64)"}, {"dark", "rgb(255, 255, 255)"},
			} {
				if evaluate(`document.documentElement.dataset.bsTheme=arguments[0];
const title=document.querySelector('.bifroest-home-wordmark svg'),rect=title.getBoundingClientRect();
const emblem=document.querySelector('.bifroest-home-emblem img');
return getComputedStyle(title.querySelector('.switchable')).fill===arguments[1] &&
rect.width>300 && rect.height>100 && rect.right<=innerWidth &&
emblem.complete && emblem.naturalWidth>0 && emblem.getBoundingClientRect().width>=220 &&
document.querySelectorAll('.td-landing-card').length===15 &&
!document.querySelector('.bifroest-logo') && document.documentElement.scrollWidth<=innerWidth;`, mode.name, mode.fill) != true {
					t.Fatalf("%s landing lost its readable SVG title, visible emblem or consistent card layout", mode.name)
				}
			}
			if evaluate(`return Array.from(document.querySelectorAll('.td-nav-menu__panel a>i,.td-landing-card__media i')).every(icon=>{
const glyph=getComputedStyle(icon,'::before').content;
return glyph!=='none' && glyph!=='normal' && glyph!=='""' &&
getComputedStyle(icon).fontFamily.includes('Font Awesome');});`) != true {
				t.Fatal("a topic icon is missing from the bundled local icon font")
			}
			for _, destination := range []string{"usecases/", "guides/"} {
				click(".td-landing-hero__actions a[href$='/" + destination + "']")
				if result := wait(`location.pathname===` + quoteJS(mount+destination)); result != true {
					t.Fatalf("landing shortcut to %s did not navigate: %v", destination, result)
				}
				navigate(mount)
			}
			for _, entry := range []struct{ label, path string }{
				{"Home", ""}, {"Getting started", "setup/"}, {"Reference", "reference/"},
				{"File formats", "formats/"}, {"Community", "community/"},
			} {
				click(".td-nav-menu-zone a[data-td-navbar-level='0'][data-td-navbar-label='" + entry.label + "']")
				if result := wait(`location.pathname===` + quoteJS(mount+entry.path)); result != true {
					t.Fatalf("native top entry %s did not navigate within the artifact: %v", entry.label, result)
				}
				if evaluate(`return document.querySelectorAll('.td-nav-menu-zone a[data-td-navbar-level="0"].active').length===1 &&
document.querySelector('.td-nav-menu-zone a[data-td-navbar-level="0"].active')?.dataset.tdNavbarLabel===arguments[0] &&
!document.querySelector('.td-shell-root') &&
!document.querySelector('.td-section-index') &&
(arguments[0]==='Home' ? !!document.querySelector('.td-landing-hero') : !!document.querySelector('#td-section-nav')) &&
Array.from(document.querySelectorAll('#td-section-nav a')).every(link=>![
'Home','Getting started','Reference','File formats','Community'].includes(link.textContent.trim()) ||
link.textContent.trim()===arguments[0]);`, entry.label) != true {
					t.Fatalf("%s: sidebar or active navigation still includes other main sections", entry.label)
				}
			}
			navigate(mount + "concept/")
			if evaluate(`return JSON.stringify(Array.from(document.querySelectorAll(
'#td-section-nav > .td-shell-tree__list--1 > li > .td-shell-tree__row > a')).map(a=>a.textContent.trim()))===
JSON.stringify(['Welcome','Concept','Use cases','Choosing Bifröst','Guides']) &&
!document.querySelector('#td-section-nav > ul > .td-shell-tree__item--group');`) != true {
				t.Fatal("Home destinations are not independent top-level sidebar rows")
			}
			homeParent := element(".td-nav-menu-zone a[data-td-navbar-level='0'][data-td-navbar-label='Home']")
			webdriver(t, driver, "POST", base+"/actions", map[string]any{"actions": []any{map[string]any{
				"type": "pointer", "id": "menu-mouse", "parameters": map[string]string{"pointerType": "mouse"},
				"actions": []any{map[string]any{
					"type": "pointerMove", "duration": 100,
					"origin": map[string]string{"element-6066-11e4-a52e-4f735466cecf": homeParent}, "x": 0, "y": 0,
				}},
			}}})
			if result := wait(`document.querySelector('[aria-controls="td-navbar-desktop-home-0"]').getAttribute('aria-expanded')==='true' &&
document.querySelector('#td-navbar-desktop-home-0 a').checkVisibility()`); result != true {
				t.Fatalf("native Home dropdown did not open on genuine mouse hover: %v", result)
			}
			for _, label := range []string{"Home", "Getting started", "Reference", "File formats", "Community"} {
				parent := ".td-nav-menu-zone a[data-td-navbar-level='0'][data-td-navbar-label='" + label + "']"
				webdriver(t, driver, "POST", base+"/element/"+element(parent)+"/value", map[string]string{"text": "\ue015"})
				if result := wait(`(()=>{const parent=document.querySelector(` + quoteJS(parent) + `);
const panel=document.getElementById(parent.getAttribute('aria-controls'));
return parent.getAttribute('aria-expanded')==='true' && !panel.hidden &&
document.activeElement===panel.querySelector('a') && !!panel.querySelector('i');})()`); result != true {
					t.Fatalf("%s native dropdown did not open with ArrowDown: %v", label, result)
				}
				webdriver(t, driver, "POST", base+"/element/"+element(parent)+"/value", map[string]string{"text": "\ue00c"})
				if result := wait(`document.querySelector(` + quoteJS(parent) + `).getAttribute('aria-expanded')==='false' &&
document.activeElement===document.querySelector(` + quoteJS(parent) + `)`); result != true {
					t.Fatalf("%s native dropdown did not close and restore focus with Escape: %v", label, result)
				}
			}
			// A genuine native dropdown link must navigate, not just disclose.
			webdriver(t, driver, "POST", base+"/element/"+element(".td-nav-menu-zone a[data-td-navbar-label='Home']")+"/value",
				map[string]string{"text": "\ue015"})
			click("#td-navbar-desktop-home-0 a[data-td-navbar-label='Guides']")
			if result := wait(`location.pathname===` + quoteJS(mount+"guides/")); result != true {
				t.Fatalf("generated native dropdown link did not navigate: %v", result)
			}
			webdriver(t, driver, "POST", base+"/element/"+element(".td-nav-menu-zone a[data-td-navbar-level='0'][data-td-navbar-label='Reference']")+"/value",
				map[string]string{"text": "\ue015"})
			click("#td-navbar-desktop-reference-2 a[data-td-navbar-label='Transports']")
			if evaluate(`return document.querySelector('h1')?.textContent==='Transports' &&
 Array.from(document.querySelectorAll('#td-section-nav a')).some(a=>a.pathname===location.pathname &&
 a.getAttribute('aria-current')==='page');`) != true {
				t.Fatal("Reference dropdown did not open the Transports overview and select its sidebar entry")
			}
			click(".td-content ol a[href$='/reference/transports/tls/']")
			if evaluate(`return document.querySelector('h1')?.textContent==='TLS';`) != true {
				t.Fatal("Transports variant did not navigate to the TLS reference")
			}
			navigate(mount + "setup/docker/")
			click(".td-content a[href='../../reference/configuration/']")
			if result := wait(`location.pathname===` + quoteJS(mount+"reference/configuration/")); result != true {
				t.Fatalf("Docker configuration link escaped the current mount: %v", result)
			}
			navigate(mount + "reference/environment/docker/")
			evaluate(`document.dispatchEvent(new KeyboardEvent('keydown',{key:'k',ctrlKey:true,bubbles:true}));return true;`)
			if evaluate(`return window.OinkCommandPalette.instance.isOpen();`) != true {
				t.Fatal("keyboard search shortcut did not open the native palette")
			}
			evaluate(`document.dispatchEvent(new KeyboardEvent('keydown',{key:'Escape',bubbles:true}));return true;`)
			if evaluate(`return window.OinkCommandPalette.instance.isOpen();`) != false {
				t.Fatal("Escape did not close the native palette")
			}
			evaluate(`Object.defineProperty(navigator,'clipboard',{configurable:true,value:{writeText(value){
window.bifroestCopiedText=value;return Promise.resolve();}}});
 const block=Array.from(document.querySelectorAll('[data-td-code]'))
 .find(block=>block.querySelector('code')?.textContent.includes('{{.name | eq "ssh"}}'));
 if(!block)return false;block.querySelector('[data-td-code-copy]').click();return true;`)
			copy := evaluate(`return window.bifroestCopiedText;`)
			if text, ok := copy.(string); !ok || !strings.Contains(text, `{{.name | eq "ssh"}}`) || strings.Contains(text, "<span") {
				t.Fatalf("native copy action damaged the literal example: %v", copy)
			}
			navigate(mount + "reference/connection/ssh/#property-banner")
			if evaluate(`const heading=document.querySelector('#property-proxyProtocol');
const meta=heading.nextElementSibling;
const icon=document.querySelector('#property-banner + p [data-hint-type="templated"]');
return Math.abs(heading.getBoundingClientRect().top-meta.getBoundingClientRect().top)<8 &&
 meta.textContent.trim()===': bool = false' && icon?.parentElement.pathname===arguments[0]+'reference/templating/';`, mount) != true {
				t.Fatal("desktop SSH properties lost their inline signature or linked template icon")
			}
			if evaluate(`const heading=document.querySelector('#unauthenticatedAudit-property-interval');
const meta=heading.nextElementSibling,link=heading.querySelector('.td-heading-self-link');
const colon=document.createRange();colon.setStart(meta.firstChild,0);colon.setEnd(meta.firstChild,1);
const colonRect=colon.getBoundingClientRect();
const gap=colonRect.left-heading.querySelector('code').getBoundingClientRect().right;
return Math.abs(gap)<0.25 && meta.querySelector('a').getBoundingClientRect().left>colonRect.right &&
getComputedStyle(link).display==='none' &&
link.getAttribute('href')==='#'+heading.id;`) != true {
				t.Fatal("the property colon must touch its name without the inline permalink taking up space")
			}
			evaluate(`Object.defineProperty(navigator,'clipboard',{configurable:true,value:{writeText(value){
window.bifroestCopiedText=value;return Promise.resolve();}}});
document.querySelector('#property-banner').parentElement.nextElementSibling.querySelector('[data-td-code-copy]').click();return true;`)
			if copy := evaluate(`return window.bifroestCopiedText?.trim();`); copy != sshBannerDefault {
				t.Fatalf("SSH banner copy lost its literal JSON/default escapes: %q", copy)
			}
			navigate(mount + "reference/environment/docker/")
			for query, anchor := range map[string]string{
				"loginAllowed":   "property-loginAllowed",
				"--identityFile": "key-export-public-flag-identityFile",
			} {
				evaluate(`window.OinkCommandPalette.instance.open();const input=document.querySelector('#td-shell-search input');
input.value=arguments[0];input.dispatchEvent(new Event('input',{bubbles:true}));return true;`, query)
				result := wait(`window.OinkCommandPalette.instance.rows().find(row=>row.type==='page' && row.ref.endsWith('#` + anchor + `'))`)
				row, ok := result.(map[string]any)
				if !ok || row["ref"] == nil {
					t.Fatalf("search %q failed: %v", query, result)
				}
				target, err := url.Parse(row["ref"].(string))
				if err != nil {
					t.Fatal(err)
				}
				if !strings.HasPrefix(target.Path, mount+"reference/") {
					t.Fatalf("search escaped the current mount: %v", row)
				}
				navigate(target.Path + "#" + target.Fragment)
				if evaluate(`return !!document.getElementById(arguments[0]);`, anchor) != true {
					t.Fatalf("missing result target %s", anchor)
				}
			}
			navigate(mount + "reference/environment/docker/")
			if evaluate(`return document.querySelector('[data-bifroest-release-banner]').hidden;`) != true {
				t.Fatal("latest release incorrectly marked outdated")
			}
			if evaluate(`const trigger=document.querySelector('.td-nav-version-menu button');
const label=trigger.querySelector('.bifroest-version-label');
return label?.checkVisibility() && label.textContent==='v1.2.3-beta1' &&
!trigger.querySelector('.fa-code-branch').checkVisibility() &&
trigger.getAttribute('aria-label').includes(label.textContent);`) != true {
				t.Fatal("wide version trigger does not show the current artifact before loading metadata")
			}
			click(".td-nav-version-menu [data-td-nav-hover-trigger]")
			if result := wait(`document.querySelector('.td-nav-version-menu [aria-expanded]')?.getAttribute('aria-expanded')==='true' &&
 document.querySelector('.td-nav-version-menu a[aria-current="page"]')?.textContent==='Latest (1.0.0)' &&
 document.querySelector('.td-nav-version-menu .bifroest-version-label')?.textContent==='v1.0.0' &&
 !!document.querySelector('.td-nav-version-menu a[href="/v0.7.7/"]')`); result != true {
				t.Fatal("native version menu did not load hosting choices")
			}
			if evaluate(`return getComputedStyle(document.querySelector('.td-nav-version-menu .td-nav-hover-menu__pop')).display!=='none' &&
document.querySelector('.td-version-menu a[aria-current="page"]')?.textContent==='Latest (1.0.0)';`) != true {
				t.Fatal("native version menu did not open or footer choices were not synchronized")
			}
			webdriver(t, driver, "POST", base+"/element/"+element(".td-nav-version-menu button")+"/value",
				map[string]string{"text": "\ue015"})
			if evaluate(`return document.activeElement===document.querySelector('.td-nav-version-menu a[href="/"]');`) != true {
				t.Fatal("native version-menu ArrowDown did not focus the first choice")
			}
			click(".td-nav-version-menu a[href='/v0.7.7/']")
			if result := wait(`location.pathname==='/v0.7.7/' && !!document.querySelector('.td-landing-hero h1')`); result != true {
				t.Fatalf("native version link did not navigate: %v", result)
			}
			navigate(mount + "reference/environment/docker/")
			if remote := evaluate(`return performance.getEntriesByType('resource').filter(entry =>
 new URL(entry.name).host !== location.host).map(entry => entry.name);`).([]any); len(remote) != 0 {
				t.Fatalf("unexpected external runtime requests: %v", remote)
			}
			navigate(mount + "setup/linux/#package-rpm")
			if result := wait(`document.getElementById('package-rpm-tab')?.getAttribute('aria-selected')==='true'`); result != true {
				t.Fatalf("package hash did not activate native tab: %v", result)
			}
			evaluate(`const tab=document.getElementById('package-rpm-tab');tab.focus();
tab.dispatchEvent(new KeyboardEvent('keydown',{key:'ArrowRight',bubbles:true}));return true;`)
			if result := wait(`document.getElementById('package-arch-tab')?.getAttribute('aria-selected')==='true'`); result != true {
				t.Fatalf("native package keyboard navigation failed: %v", result)
			}
			if evaluate(`const table=Array.from(document.querySelectorAll('table[data-kind="package_downloads"]')).find(el=>el.checkVisibility());
return !!table && Array.from(table.querySelectorAll('tr')).every(row=>
Array.from(row.cells).slice(-2).every(cell=>getComputedStyle(cell).textAlign==='center'));`) != true {
				t.Fatal("package download and SBOM columns are not centered")
			}
			if !editionIconsAligned(`table[data-kind="package_downloads"]`) {
				t.Fatal("download and SBOM icons or edition separators shifted off center")
			}
			navigate(mount + "setup/")
			if evaluate(`const quick=document.querySelector('table[data-kind="download_matrix"]');
const prose=document.querySelector('.td-content .td-table-scroll');
return [quick?.parentElement,prose].every(el=>{
if(!el)return false;
const css=getComputedStyle(el);
return css.borderLeftStyle==='solid' && css.borderBottomWidth==='1px' && parseFloat(css.borderBottomLeftRadius)>0 &&
Math.abs(el.clientWidth-el.querySelector('table').getBoundingClientRect().width)<1;
}) && Array.from(quick.querySelectorAll('tr')).every(row=>
getComputedStyle(row.cells[0]).textAlign!=='center' &&
Array.from(row.cells).slice(1).every(cell=>getComputedStyle(cell).textAlign==='center'));`) != true {
				t.Fatal("plain or download tables lost their outside frame or column alignment")
			}
			if !editionIconsAligned(`table[data-kind="download_matrix"]`) {
				t.Fatal("quick download edition separators are not centered across rows")
			}
			navigate(mount + "setup/source-builds/#source-windows-prepared")
			if result := wait(`document.getElementById('source-windows-prepared-tab')?.getAttribute('aria-selected')==='true'`); result != true {
				t.Fatalf("source bundle hash did not activate native tab: %v", result)
			}
			evaluate(`Object.defineProperty(navigator,'clipboard',{configurable:true,value:{writeText(value){
window.bifroestCopiedText=value;return Promise.resolve();}}});
document.querySelector('#source-windows-prepared [data-td-code-copy]').click();return true;`)
			expected := "Invoke-WebRequest -UseBasicParsing -Uri '" + release.Sources[1].URL + "' -OutFile source.tar.zst"
			copied, ok := evaluate(`return window.bifroestCopiedText;`).(string)
			if !ok || strings.TrimSpace(copied) != expected {
				t.Fatalf("source download clipboard differs:\ngot %v\nwant %s", copied, expected)
			}
			navigate(mount + "setup/docker/#image-sboms")
			evaluate(`Object.defineProperty(navigator,'clipboard',{configurable:true,value:{writeText(value){
window.bifroestCopiedText=value;return Promise.resolve();}}});
document.querySelector('[data-bifroest-image-reference]').click();return true;`)
			if copied := evaluate(`return window.bifroestCopiedText;`); copied != release.Images[0].Reference {
				t.Fatalf("image clipboard lost the manifest's exact reference: %v", copied)
			}
			navigate(mount + "reference/connection/http/")
			evaluate(`document.querySelector('button.minimum-version-note').click();return true;`)
			if result := wait(`document.getElementById('minimum-version-note-1')?.matches(':popover-open')`); result != true {
				t.Fatalf("minimum-version test coverage popover failed: %v", result)
			}
			target := evaluate(`const button=document.querySelector('button.minimum-version-note');
const rect=button.getBoundingClientRect();const minimum=1.2*parseFloat(getComputedStyle(document.documentElement).fontSize);
// Layout measurements may round a few millionths of a CSS pixel below 1.2rem.
return {width:rect.width,height:rect.height,minimum,alignment:getComputedStyle(button).verticalAlign,
ok:rect.width+0.01>=minimum && rect.height+0.01>=minimum && getComputedStyle(button).verticalAlign==='middle'};`).(map[string]any)
			if target["ok"] != true {
				t.Fatalf("minimum-version coverage note lost its aligned touch target: %v", target)
			}
			for _, route := range []struct{ from, to string }{
				{"distribution/#linux-extended", "linux/#extended"},
				{"distribution/index.html?fixture=1#image-compliance", "docker/?fixture=1#image-sboms"},
				{"on-host/#windows", "windows/#manual-zip-installation"},
				{"in-docker/#supported-platforms", "docker/#supported-platforms"},
				{"in-kubernetes/#configuration", "kubernetes/#configuration"},
			} {
				navigate(mount + "setup/" + route.from)
				if result := wait(`location.pathname+location.search+location.hash === ` + quoteJS(mount+"setup/"+route.to)); result != true {
					t.Fatalf("legacy redirect %s failed: %v", route.from, result)
				}
			}
			navigate(mount + "setup/upgrade/")
			if result := wait(`document.querySelector('.upgrade-notes-headline')?.textContent === 'Upgrade from v0.7.7 to ` + release.Version + `'`); result != true {
				t.Fatalf("explicit upgrade baseline was broadened: %v", result)
			}
			if evaluate(`return document.getElementById('upgrade-predecessor').hidden;`) != true {
				t.Fatal("explicit upgrade baseline gained a broader series hint")
			}
			// Exercise the shared script's dynamic predecessor branch without
			// changing the product page's deliberately fixed compatibility baseline.
			evaluate(`document.querySelector('.upgrade-notes-headline').removeAttribute('data-baseline');
showUpgradePredecessor();return true;`)
			if result := wait(`document.querySelector('#upgrade-predecessor a')?.getAttribute('href') === '/v0.7.7/setup/'`); result != true {
				t.Fatalf("dynamic legacy predecessor link failed: %v", result)
			}
		})
	}
	releaseState.Store(2)
	navigate(prefix + "reference/environment/docker/")
	if result := wait(`document.querySelector('[data-bifroest-release-banner]')?.textContent.includes('pre-release')`); result != true {
		t.Fatalf("prerelease banner failed: %v", result)
	}
	releaseState.Store(3)
	navigate(prefix)
	if result := wait(`(()=>{const banner=document.querySelector('[data-bifroest-release-banner="release"]');
return banner?.checkVisibility() && banner.textContent.includes("You're not viewing the latest version.") &&
banner.querySelector('a').getAttribute('href')==='/' && banner.nextElementSibling?.matches('.td-landing-landing');})()`); result != true {
		t.Fatalf("outdated release did not show a linked landing page notice: %v", result)
	}
	releaseState.Store(0)
	navigate(prefix)
	if result := wait(`performance.getEntriesByType('resource').some(entry=>entry.name.endsWith('/release.json'))`); result != true {
		t.Fatalf("release status request did not complete: %v", result)
	}
	if evaluate(`return document.querySelector('[data-bifroest-release-banner]').hidden;`) != true {
		t.Fatal("missing hosting metadata incorrectly marked a release outdated")
	}
	releaseState.Store(1)
	navigate(prefix + "reference/environment/docker/")
	click(".td-nav-version-menu button")
	if result := wait(`document.querySelector('.td-nav-version-menu a[aria-current="page"]')?.textContent==='Latest (1.0.0)' &&
document.querySelector('[data-bifroest-release-banner]')?.hidden`); result != true {
		t.Fatalf("same old artifact did not refresh release metadata: %v", result)
	}
	navigate(prefix + "reference/environment/docker/")
	evaluate(`const original=window.fetch;window.fetch=(url,...args)=>url==='/versions-v2.json'
? new Promise(resolve=>{window.resolveVersions=resolve;}) : original(url,...args);return true;`)
	click(".td-nav-version-menu button")
	webdriver(t, driver, "POST", base+"/element/"+element(".td-nav-version-menu button")+"/value",
		map[string]string{"text": "\ue015"})
	if evaluate(`return document.activeElement===document.querySelector('.td-nav-version-menu a[aria-current="page"]');`) != true {
		t.Fatal("native offline choice is not keyboard reachable while metadata loads")
	}
	evaluate(`window.resolveVersions(new Response(JSON.stringify([
{tag:'v1.0.0',title:'1.0.0',path:'/',aliases:[arguments[0]],latest:true},
{tag:'v0.7.7',title:'0.7.7',path:'/v0.7.7/'}
])));return true;`, prefix)
	if result := wait(`document.activeElement===document.querySelector('.td-nav-version-menu a[aria-current="page"]') &&
document.activeElement.textContent==='Latest (1.0.0)'`); result != true {
		t.Fatalf("loading version metadata discarded keyboard focus: %v", result)
	}
	for _, state := range []int32{0, 2} {
		menuState.Store(state)
		before := menuRequests.Load()
		navigate(prefix + "reference/environment/docker/")
		click(".td-nav-version-menu button")
		if result := wait(`performance.getEntriesByType('resource').some(entry=>entry.name.endsWith('/versions-v2.json'))`); result != true ||
			menuRequests.Load() <= before {
			t.Fatal("version menu did not request hosting metadata")
		}
		if evaluate(`return document.querySelector('.td-nav-version-menu a[aria-current="page"]')?.textContent==='v1.2.3-beta1' &&
 document.querySelector('.td-nav-version-menu a[href="https://bifroest.engity.org/latest/"]')?.textContent==='Latest stable' &&
!document.querySelector('.td-nav-version-menu a[href^="//"]');`) != true {
			t.Fatal("unavailable/invalid metadata broke the native offline links")
		}
	}
	menuState.Store(1)
	webdriver(t, driver, "POST", base+"/window/rect", map[string]int{"width": 1000, "height": 844})
	navigate(prefix + "reference/cli/key/export/public/")
	if evaluate(`const trigger=document.querySelector('.td-nav-version-menu button');
return trigger.checkVisibility() && trigger.querySelector('.fa-code-branch').checkVisibility() &&
!trigger.querySelector('.bifroest-version-label').checkVisibility();`) != true {
		t.Fatal("the narrower navbar must keep the original version icon without text")
	}
	webdriver(t, driver, "POST", base+"/window/rect", map[string]int{"width": 390, "height": 844})
	navigate(prefix + "choosing-bifroest/#feature-and-workflow-comparison")
	if evaluate(`const frame=document.querySelector('.td-content .td-table-scroll');
const headers=Array.from(frame.querySelectorAll('thead th'));
return frame.tabIndex===0 && frame.scrollWidth>frame.clientWidth && getComputedStyle(frame).overflowX==='auto' &&
headers.length===5 && headers.every(th=>th.getBoundingClientRect().width>=144) &&
document.documentElement.scrollWidth<=innerWidth;`) != true {
		t.Fatal("narrow comparison table squeezed its columns instead of allowing horizontal scrolling")
	}
	webdriver(t, driver, "POST", base+"/element/"+element(".td-content .td-table-scroll")+"/value",
		map[string]string{"text": "\ue014"})
	if result := wait(`document.querySelector('.td-content .td-table-scroll').scrollLeft>0`); result != true {
		t.Fatalf("comparison table did not scroll with ArrowRight: %v", result)
	}
	navigate(prefix + "formats/")
	if evaluate(`const frame=document.querySelector('.td-content .td-table-scroll');
frame.style.maxWidth='280px';
const headers=Array.from(frame.querySelectorAll('thead th'));
frame.scrollLeft=frame.scrollWidth;
return frame.tabIndex===0 && headers.length===3 &&
headers.every(th=>th.getBoundingClientRect().width>=120) && frame.scrollLeft>0 &&
document.documentElement.scrollWidth<=innerWidth;`) != true {
		t.Fatal("ordinary three-column tables must also keep readable widths and scroll when constrained")
	}
	navigate(prefix + "setup/#quick-downloads")
	if evaluate(`const table=document.querySelector('table[data-kind="download_matrix"]');
const frame=table.parentElement;
frame.scrollLeft=frame.scrollWidth;
return frame.tabIndex===0 && frame.scrollLeft>0 && document.documentElement.scrollWidth<=innerWidth;`) != true {
		t.Fatal("wide download table needs to scroll inside its own focusable frame on a narrow screen")
	}
	if !editionIconsAligned(`table[data-kind="download_matrix"]`) {
		t.Fatal("quick download icons lost alignment in the narrow scrollable frame")
	}
	navigate(prefix + "reference/cli/key/export/public/")
	if evaluate(`return document.documentElement.scrollWidth <= innerWidth;`) != true {
		t.Fatal("mobile page overflows horizontally")
	}
	evaluate(`document.querySelector('[data-td-shell-drawer-open]').click();return true;`)
	if result := wait(`document.querySelector('[data-td-shell-drawer-open]').getAttribute('aria-expanded') === 'true'`); result != true {
		t.Fatalf("mobile navigation did not open: %v", result)
	}
	if evaluate(`return !document.querySelector('.td-shell-root') &&
Array.from(document.querySelectorAll('#td-section-nav a')).every(link=>new URL(link.href).pathname.startsWith(arguments[0]+'reference/')) &&
document.querySelector('.td-nav-menu-zone a[data-td-navbar-level="0"].active')?.dataset.tdNavbarLabel==='Reference';`, prefix) != true {
		t.Fatal("mobile sidebar is not scoped to the current reference section")
	}
	evaluate(`document.dispatchEvent(new KeyboardEvent('keydown',{key:'Escape',bubbles:true}));return true;`)
	// aria-expanded flips before the drawer finishes its closing animation.
	if result := wait(`(()=>{
 const link=document.querySelector('.td-nav-menu-zone a[data-td-navbar-label="Home"]');
 const box=link.getBoundingClientRect();
 return document.querySelector('[data-td-shell-drawer-open]').getAttribute('aria-expanded')==='false' &&
 link.contains(document.elementFromPoint(box.x+box.width/2,box.y+box.height/2));
})()`); result != true {
		t.Fatalf("Escape did not close mobile navigation: %v", result)
	}
	click(".td-nav-menu-zone a[data-td-navbar-label='Home']")
	if result := wait(`location.pathname===` + quoteJS(prefix) + ` &&
document.querySelector('.td-nav-menu-zone a[data-td-navbar-level="0"].active')?.dataset.tdNavbarLabel==='Home' &&
!!document.querySelector('.td-landing-hero') && !document.querySelector('#td-section-nav') &&
document.documentElement.scrollWidth<=innerWidth &&
!!document.querySelector('.td-landing-hero__actions a[href$="/setup/"]') &&
!!document.querySelector('link[rel="icon"][type="image/svg+xml"]')`); result != true {
		t.Fatalf("phone main navigation did not switch sidebar sections: %v", result)
	}
	if evaluate(`const title=document.querySelector('.bifroest-home-wordmark svg').getBoundingClientRect();
return title.width>200 && title.right<=innerWidth &&
!document.querySelector('.bifroest-home-emblem').checkVisibility() &&
 ['usecases/','guides/'].every(path=>Array.from(document.querySelectorAll('.td-landing-hero__actions a')).some(a=>a.pathname===arguments[0]+path)) &&
getComputedStyle(document.querySelector('#more-topics .td-landing-card-grid')).gridTemplateColumns.split(' ').length===1;`, prefix) != true {
		t.Fatal("narrow landing lost its SVG wordmark, direct topic shortcuts or single-column cards")
	}
	checkHomeActions(t)
	navigate(prefix + "reference/cli/key/export/public/")
	// OINK deliberately moves version selection out of the phone's header
	// and into its persistent footer. Keep that responsive behavior unchanged.
	if evaluate(`return document.querySelector('.td-nav-version-menu button').checkVisibility();`) != false {
		t.Fatal("phone header no longer follows OINK's native utility layout")
	}
	click(".td-version-menu button")
	if result := wait(`document.querySelector('.td-version-menu a[href="/v0.7.7/"]')?.checkVisibility()`); result != true {
		t.Fatalf("mobile native version menu failed: %v", result)
	}
	if evaluate(`const rect=document.querySelector('.td-version-menu .td-version-menu__list').getBoundingClientRect();
return rect.left>=0 && rect.right<=innerWidth+0.01;`) != true {
		t.Fatal("native version menu extends beyond the narrow viewport")
	}
	evaluate(`document.dispatchEvent(new KeyboardEvent('keydown',{key:'Escape',bubbles:true}));return true;`)
	if result := wait(`document.querySelector('.td-version-menu button')?.getAttribute('aria-expanded')==='false'`); result != true {
		t.Fatalf("Escape did not close native version menu: %v", result)
	}
	click(".td-version-menu button")
	if result := wait(`document.querySelector('.td-version-menu a[href="/v0.7.7/"]')?.checkVisibility()`); result != true {
		t.Fatalf("native footer version menu failed: %v", result)
	}
	click(".td-version-menu a[href='/v0.7.7/']")
	if result := wait(`location.pathname==='/v0.7.7/'`); result != true {
		t.Fatalf("mobile version link did not navigate: %v", result)
	}
	navigate(prefix + "reference/cli/key/export/public/")
	evaluate(`document.querySelector('[data-td-page-actions-toggle]').click();return true;`)
	if result := wait(`document.querySelector('[data-td-page-actions-toggle]')?.getAttribute('aria-expanded')==='true'`); result != true {
		t.Fatalf("native repository action menu did not open: %v", result)
	}
	if evaluate(`const expected='https://github.com/engity-com/bifroest/edit/main/docs/reference/cli/key/export/public.md';
return document.querySelector('[data-td-action="edit_page"]')?.href===expected;`) != true {
		t.Fatal("native edit action points away from the actual Hugo source")
	}
	evaluate(`document.dispatchEvent(new KeyboardEvent('keydown',{key:'Escape',bubbles:true}));return true;`)
	light := evaluate(`document.documentElement.setAttribute('data-bs-theme','light');return getComputedStyle(document.documentElement).backgroundColor;`)
	dark := evaluate(`document.documentElement.setAttribute('data-bs-theme','dark');return getComputedStyle(document.documentElement).backgroundColor;`)
	if light == dark {
		t.Fatal("dark theme did not apply")
	}
	if result := wait(`performance.getEntriesByType('resource').some(entry=>entry.name.endsWith('/release.json'))`); result != true {
		t.Fatal("release metadata did not finish loading before the PR check")
	}
	before := metadataRequests.Load()
	navigate("/pr-42/reference/environment/docker/")
	click(".td-version-menu button")
	if result := wait(`document.querySelector('.td-version-menu a[aria-current="page"]')?.textContent==='PR-42' &&
!!document.querySelector('.td-version-menu a[href="/v0.7.7/"]')`); result != true {
		t.Fatal("PR version menu lost the preview or published release choices")
	}
	if metadataRequests.Load() != before || evaluate(`const notice=document.querySelector('[data-bifroest-release-banner="preview"]');
return notice?.checkVisibility() && notice.textContent.includes("You're viewing a pull request preview (PR-42).") &&
notice.querySelector('a').href==='https://bifroest.engity.org/';`) != true {
		t.Fatal("PR preview impersonates a published release")
	}
	t.Log("Native Firefox: Slate, accessible landing and unclipped Actions, direct topic shortcuts, scoped desktop/phone navigation (including Transports), SVG wordmark, native version menus, table frames and download alignment, search, tabs/copy, redirects, upgrade ancestry, popovers and dark palette checked.")
}

func quoteJS(value string) string {
	raw, _ := json.Marshal(value)
	return string(raw)
}

func webdriver(t *testing.T, endpoint, method, path string, payload any) any {
	t.Helper()
	var body io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		body = bytes.NewReader(raw)
	}
	request, err := http.NewRequestWithContext(t.Context(), method, strings.TrimSuffix(endpoint, "/")+path, body)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = response.Body.Close() }()
	var result struct {
		Value any `json:"value"`
	}
	if err := json.NewDecoder(response.Body).Decode(&result); err != nil {
		t.Fatal(err)
	}
	if response.StatusCode >= 400 {
		t.Fatalf("WebDriver %s %s: %v", method, path, result.Value)
	}
	return result.Value
}
