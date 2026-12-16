package union

import (
	"net/url"
	"sync/atomic"
)

// scene is one console switch that changes how the federation behaves.
type scene struct {
	key, title, description string
	flag                    *atomic.Bool
}

// sceneList is every scene, in the order the tour reaches them.
func (w *World) sceneList() []scene {
	s := &w.scenes
	return []scene{
		{key: "forge", title: "EastID forges its assurance mark", flag: &s.ForgeEastmarkMark,
			description: "EastID publishes a level-of-assurance Trust Mark it signed itself. It verifies as a signature — EastID is a federation member — but the Union doesn't accredit EastID to issue it, so services refuse it."},
		{key: "suspend", title: "Suspend Eastmark", flag: &s.SuspendEastmark,
			description: "The Union stops vouching for Eastmark's authority. Cross-border sign-ins with EastID fail; Eastmark's own services, which also trust their national authority directly, keep working."},
		{key: "compromise", title: "Eastmark's authority is compromised", flag: &s.CompromiseEastmark,
			description: "Eastmark's authority vouches for an impostor at bank.northland.localhost. The Union's naming constraints confine Eastmark to *.eastmark.localhost, so the impostor fails to resolve through the Union — but not for anyone who trusts Eastmark's authority directly, like EastID: naming constraints protect only those who rely on the Union."},
		{key: "sector", title: "Eastmark Telecom claims the bank's sector", flag: &s.ClaimBankSector,
			description: "Eastmark Telecom publishes the bank's redirect URI as its own, hoping to be given the same pairwise subs as the bank and link its customers to the bank's. Identity providers give a federation service the sector of its own Entity Identifier's host, and refuse to register one whose redirect URIs are on another host, so sign-ins at the telco fail."},
		{key: "downgrade", title: "The bank stops accepting ES512", flag: &s.BankDropsES512,
			description: "A new release of the bank's service drops ES512 from the ID token algorithms it accepts and lists. The bank's metadata can narrow what EastID holds it to, never widen it, so EastID doesn't fall back to ES256: it refuses to register the bank, and the bank's sign-ins with EastID fail with invalid_client. NorthID and SouthID, which hold the bank to nothing, keep registering it with ES256."},
	}
}

// activeScenes is the title of every scene that's on.
func (w *World) activeScenes() []string {
	var on []string
	for _, s := range w.sceneList() {
		if s.flag.Load() {
			on = append(on, s.title)
		}
	}
	return on
}

// tourStep is one step of the console's "Start here" walkthrough.
type tourStep struct {
	Title, Do, Notice string
	Links             []tourLink
	// Scene, when set, is the scene this step turns on.
	Scene *sceneRow
}

type tourLink struct{ Text, Href string }

// tour is the walkthrough: the README's "What to try", then each scene.
func (c *console) tour() []tourStep {
	bank := c.w.URL("bank.southport.localhost", "/")
	telco := c.w.URL("telco.eastmark.localhost", "/")
	resolve := func(host, via string) string {
		return "/resolve?via=" + via + "&subject=" + url.QueryEscape(c.w.entityID(host))
	}
	scenes := map[string]*sceneRow{}
	for _, row := range c.sceneRows() {
		scenes[row.Key] = &row
	}
	openBank := tourLink{"Open the bank", bank}
	openTelecom := tourLink{"Open the telecom", telco}
	return []tourStep{
		{
			Title: "Sign in across a border",
			Do:    "Open Southport Savings Bank, choose EastID, and sign in as an Eastmark citizen.",
			Notice: "Neither the bank nor EastID was ever told about the other. Each resolved the other's Trust Chain up to the Union on first contact " +
				"— the requests appear under Recent federation traffic below.",
			Links: []tourLink{openBank},
		},
		{
			Title:  "Share only what you choose",
			Do:     "Sign in again, and untick Home address on EastID's consent page.",
			Notice: "Only what's ticked leaves EastID: the bank's page shows the address as not shared.",
			Links:  []tourLink{openBank},
		},
		{
			Title: "See the Union's rules applied",
			Do:    "Open the bank's Trust Chain.",
			Notice: "Compare the metadata the bank declares with the result after every superior's policy: the Union removes one of its three grant types, " +
				"and Southport requires services to publish a contact.",
			Links: []tourLink{{"Bank's trust chain", resolve("bank.southport.localhost", "union")}},
		},
		{
			Title: "One citizen, a different sub at each service",
			Do:    "Sign in with EastID as the same citizen at the bank and at Eastmark Telecom, then look at Pairwise subjects below.",
			Notice: "EastID gave each service its own sub for that citizen, so the two can't link them by sub. Each service asked for pairwise subs in its metadata; " +
				"its sector is its own Entity Identifier's host. The two services can still link the citizen by any claim they both receive, such as their name.",
			Links: []tourLink{openBank, openTelecom},
		},
		{
			Title:  "Check an assurance mark",
			Do:     "Open EastID's Trust Chain.",
			Notice: "Its level-of-assurance Trust Mark was issued by Eastmark's Accreditation Office — an issuer the Union lists as accredited — so services accept EastID.",
			Links:  []tourLink{{"EastID's trust chain", resolve(countryHost("id", "eastmark"), "union")}},
		},
		{
			Title: "Hold one service to a stronger algorithm",
			Do:    "Sign in with EastID at the bank and at Eastmark Telecom, then look at Automatic registrations below.",
			Notice: "Eastmark's banking rules have ID tokens for a bank signed with ES512 (ECDSA on P-521), so EastID's operator holds the bank to it. " +
				"The bank lists ES256 and ES512 in its metadata, so EastID registers it with ES512; the telecom lists none, and gets EastID's first choice, ES256. " +
				"Each welcome page names the algorithm its ID token was signed with.",
			Links: []tourLink{openBank, openTelecom},
		},
		{
			Title:  "A provider forges its mark",
			Do:     "Turn the scene on, then open the bank and EastID's Trust Chain again.",
			Notice: "The bank refuses EastID: the forged mark's signature is valid, but EastID isn't accredited to issue it.",
			Links:  []tourLink{openBank, {"EastID's trust chain", resolve(countryHost("id", "eastmark"), "union")}},
			Scene:  scenes["forge"],
		},
		{
			Title:  "Suspend a country",
			Do:     "Turn off the forgery, turn this scene on, then sign in with EastID at the bank and at Eastmark Telecom.",
			Notice: "The bank can no longer reach EastID through the Union. Eastmark Telecom still can: it also trusts Eastmark's own authority directly.",
			Links:  []tourLink{openBank, openTelecom},
			Scene:  scenes["suspend"],
		},
		{
			Title:  "Contain a compromised authority",
			Do:     "Turn the scene on, then resolve the impostor both ways.",
			Notice: "Eastmark's authority now vouches for a Northland host. Through the Union, naming constraints reject it; through Eastmark's authority alone, it resolves — so EastID, which trusts that authority directly, isn't protected by the Union's constraint.",
			Links: []tourLink{
				{"Impostor, trusting the Union", resolve(impostorHost, "union")},
				{"Impostor, trusting Eastmark", resolve(impostorHost, "eastmark")},
			},
			Scene: scenes["compromise"],
		},
		{
			Title:  "Claim another service's sector",
			Do:     "Turn the scene on, then sign in with EastID at Eastmark Telecom.",
			Notice: "The telecom now publishes the bank's redirect URI, hoping to be given the bank's pairwise subs. EastID refuses to register it: a federation service's redirect URIs must be on its own Entity Identifier's host, which is its sector.",
			Links:  []tourLink{openTelecom},
			Scene:  scenes["sector"],
		},
		{
			Title:  "Drop the stronger algorithm",
			Do:     "Turn the scene on, then sign in at the bank with EastID, and with NorthID.",
			Notice: "The bank no longer lists ES512. EastID refuses to register it rather than fall back to ES256, and Automatic registrations shows why; NorthID still signs the bank in, with ES256. A provider remembers a registration for 10 seconds, so the scene can take that long to apply.",
			Links:  []tourLink{openBank},
			Scene:  scenes["downgrade"],
		},
	}
}
