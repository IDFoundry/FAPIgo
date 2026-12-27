package checkout

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"time"

	"go.idfoundry.dev/fapigo/extension"
	"go.idfoundry.dev/fapigo/server"
)

// phone is Alder Bank's app on Sam's phone: where a request started on
// another device is shown, with what it's for, and approved or denied.
// It stands in for a native app, so the console page can frame it. An
// approval page served to a browser must refuse framing, as
// server.AuthorizationPageHeaders makes it.
type phone struct {
	w     *World
	owner customer
}

func (w *World) newPhone() *phone {
	p := &phone{w: w, owner: customers[0]}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", p.home)
	mux.HandleFunc("GET /request", p.request)
	// Approvals only from the phone's own pages.
	mux.Handle("POST /decide", http.NewCrossOriginProtection().Handler(http.HandlerFunc(p.decide)))
	w.router[phoneHost] = mux
	return p
}

// notificationView is one pending request on the phone's home screen.
type notificationView struct {
	ID, ClientName, Summary string
	Expires                 string
}

// bankUnreachable is the heading of a page the bank's server couldn't
// answer for.
const bankUnreachable = "The bank couldn't be reached"

func (p *phone) home(w http.ResponseWriter, r *http.Request) {
	pending, err := p.w.bank.pendingFor(r.Context(), p.owner)
	if err != nil {
		p.w.renderError(w, phoneHost, http.StatusInternalServerError, bankUnreachable, publicMessage(err, tryAgain))
		return
	}
	var views []notificationView
	for _, req := range pending {
		views = append(views, notificationView{
			ID: req.ID, ClientName: clientName(req.Interaction), Summary: summary(req.Interaction.AuthorizationDetails),
			Expires: time.Until(req.ExpiresAt).Round(time.Second).String(),
		})
	}
	page := phoneHomePage{Page: p.w.page("Alder Bank", phoneHost), Owner: p.owner.name, Notifications: views}
	page.Refresh = true // checks for new requests
	p.w.render(w, "phone-home", page)
}

func clientName(interaction server.BackchannelInteractionRequest) string {
	if interaction.ClientDisplay.Name != "" {
		return interaction.ClientDisplay.Name
	}
	return string(interaction.ClientID)
}

// summary is a one-line description of what a request asks for.
func summary(values extension.RARValues) string {
	var parts []string
	for _, pay := range paymentsOf(values) {
		parts = append(parts, "Pay €"+pay.InstructedAmount.Amount)
	}
	for range accountAccessOf(values) {
		parts = append(parts, "Read your accounts")
	}
	if len(parts) == 0 {
		return "Sign in"
	}
	return strings.Join(parts, " · ")
}

// paymentView is one payment on the approval screen. Payee is the name
// Alder Bank has on record for the account; CreditorName and Reference
// are only what the merchant wrote.
type paymentView struct {
	Amount, Payee, CreditorName, IBAN, Reference, DebitAccount string
	PayeeVerified                                              bool
}

// accessView is an account-access request on the approval screen, with
// every account and action it asks for, each one the customer can
// untick.
type accessView struct {
	Accounts []option
	Actions  []option
}

type option struct{ Value, Label string }

var actionLabels = map[string]string{
	readBalances: "See balances", readTransactions: "See transactions", readStandingOrders: "See standing orders",
}

func (p *phone) request(w http.ResponseWriter, r *http.Request) {
	req, ok, err := p.w.bank.lookup(r.Context(), p.owner, r.URL.Query().Get("id"))
	if err != nil {
		p.w.renderError(w, phoneHost, http.StatusInternalServerError, bankUnreachable, publicMessage(err, tryAgain))
		return
	}
	if !ok {
		p.nothingToApprove(w)
		return
	}
	interaction := req.Interaction
	page := approvalPage{
		Page: p.w.page("Alder Bank", phoneHost), ID: req.ID, ClientName: clientName(interaction),
		BindingMessage: interaction.BindingMessage, Expires: time.Until(req.ExpiresAt).Round(time.Second).String(),
	}
	for _, pay := range paymentsOf(interaction.AuthorizationDetails) {
		payee, verified := payees[pay.CreditorAccount.IBAN]
		page.Payments = append(page.Payments, paymentView{
			Amount: "€" + pay.InstructedAmount.Amount, Payee: payee, PayeeVerified: verified,
			CreditorName: pay.CreditorName, IBAN: pay.CreditorAccount.IBAN, Reference: pay.RemittanceMessage,
			DebitAccount: describeAccount(p.owner.accounts[0]),
		})
	}
	for _, access := range accountAccessOf(interaction.AuthorizationDetails) {
		var view accessView
		for _, a := range access.Accounts {
			label := a.IBAN + " (not your account)"
			if acct, ok := p.owner.account(a.IBAN); ok {
				label = describeAccount(acct)
			}
			view.Accounts = append(view.Accounts, option{Value: a.IBAN, Label: label})
		}
		for _, action := range access.Actions {
			view.Actions = append(view.Actions, option{Value: action, Label: actionLabels[action]})
		}
		page.Access = append(page.Access, view)
	}
	p.w.render(w, "phone-approve", page)
}

func describeAccount(a bankAccount) string {
	return a.name + " ····" + a.iban[len(a.iban)-4:]
}

func (c customer) account(iban string) (bankAccount, bool) {
	for _, a := range c.accounts {
		if a.iban == iban {
			return a, true
		}
	}
	return bankAccount{}, false
}

// decide approves or denies a request. An approved payment is granted
// exactly as asked; an account-access request is granted for only the
// accounts and actions left ticked.
func (p *phone) decide(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		p.w.renderError(w, phoneHost, http.StatusBadRequest, "Malformed form", formUnreadable)
		return
	}
	req, ok, err := p.w.bank.lookup(r.Context(), p.owner, r.PostForm.Get("id"))
	if err != nil {
		p.w.renderError(w, phoneHost, http.StatusInternalServerError, bankUnreachable, publicMessage(err, tryAgain))
		return
	}
	if !ok { // answered or expired meanwhile
		p.nothingToApprove(w)
		return
	}
	approve := r.PostForm.Get("decision") == "approve"
	var granted []json.RawMessage
	if approve {
		if granted, err = grantFromForm(req.Interaction, r.PostForm["account"], r.PostForm["action"]); err != nil {
			p.w.renderError(w, phoneHost, http.StatusBadRequest, "Nothing approved", publicMessage(err, tryAgain))
			return
		}
	}
	if err := p.w.bank.decide(r.Context(), p.owner, req, approve, granted); err != nil {
		p.w.renderError(w, phoneHost, http.StatusInternalServerError, "The bank couldn't record that", publicMessage(err, tryAgain))
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// grantFromForm is what the customer approved: every payment as asked,
// and each account-access request narrowed to the ticked accounts and
// actions. The server checks the result is a narrowing of the request
// (RARDefinition.ValidateGrant), so a tampered form can't widen it.
func grantFromForm(interaction server.BackchannelInteractionRequest, accounts, actions []string) ([]json.RawMessage, error) {
	var granted []json.RawMessage
	for _, pay := range paymentsOf(interaction.AuthorizationDetails) {
		raw, err := extension.RAREncode(paymentInitiationType, pay)
		if err != nil {
			return nil, err
		}
		granted = append(granted, raw)
	}
	for _, access := range accountAccessOf(interaction.AuthorizationDetails) {
		var narrowed accountInformation
		for _, a := range access.Accounts {
			if slices.Contains(accounts, a.IBAN) {
				narrowed.Accounts = append(narrowed.Accounts, a)
			}
		}
		for _, action := range access.Actions {
			if slices.Contains(actions, action) {
				narrowed.Actions = append(narrowed.Actions, action)
			}
		}
		if len(narrowed.Accounts) == 0 || len(narrowed.Actions) == 0 {
			return nil, errNothingTicked
		}
		raw, err := extension.RAREncode(accountInformationType, narrowed)
		if err != nil {
			return nil, err
		}
		granted = append(granted, raw)
	}
	return granted, nil
}

type errorString string

func (e errorString) Error() string { return string(e) }

const errNothingTicked = errorString("tick at least one account and one thing Pocketwise may see, or deny the request")

// nothingToApprove answers for a request that isn't waiting on the
// customer any more.
func (p *phone) nothingToApprove(w http.ResponseWriter) {
	p.w.renderError(w, phoneHost, http.StatusNotFound, "Nothing to approve", "This request was already answered, or has expired.")
}
