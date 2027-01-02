package integration

import (
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/ryanfowler/gotcha/internal/clitest"
	"github.com/ryanfowler/gotcha/internal/report"
)

// responses has functions that send a request. The comment of each function tells the confidence of its finding: proven, likely, or
// none. For "likely, released", the function keeps no connection. After a colon, there is a part of the only assumption.
const responses = `package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	neturl "net/url"
	"strings"
	"time"

	"example.com/demo/dep"
	"example.com/demo/internal/hidden"
)

func main() {}

var functions = map[string]func(string){
	"discard": discard, "status": status, "ownClient": ownClient, "helper": helper, "readAll": readAll, "anyMethod": anyMethod,
	"timeLimit": timeLimit, "background": background, "anyContext": anyContext, "canceled": canceled, "noContent": noContent, "closed": closed,
	"headed": headed, "labeled": labeled, "canceledLoop": canceledLoop, "retried": retried, "closedLoop": closedLoop,
	"closedFirst": closedFirst, "ownTransport": ownTransport, "clonedTransport": clonedTransport, "literalDial": literalDial,
	"closedDial": closedDial, "canceledTransport": canceledTransport, "givenTransport": givenTransport, "zeroLimit": zeroLimit,
	"anyLimit": anyLimit, "limitInLiteral": limitInLiteral, "limitThroughCopy": limitThroughCopy, "changedByHelper": changedByHelper,
	"inField": inField, "limitedField": limitedField, "lateField": lateField, "embeddedValue": embeddedValue, "limitedValue": limitedValue,
	"addressField": addressField, "convertedField": convertedField, "exportedField": exportedField, "givenField": givenField,
	"variable": variable, "exportedVariable": exportedVariable, "limitedVariable": limitedVariable, "changedVariable": changedVariable, "choice": choice, "limitedChoice": limitedChoice, "nilClient": nilClient, "nilClientHead": nilClientHead, "givesClient": givesClient, "givesLimited": givesLimited, "givesPlain": hidden.SendPlain,
	"requestHelper": requestHelper, "requestHelperAny": requestHelperAny, "canceledHelper": canceledHelper,
	"canceledTwice": canceledTwice, "headHelper": headHelper, "mixedHelper": mixedHelper, "unreadPath": unreadPath,
	"readBefore": readBefore, "requestCancel": requestCancel, "lateDefer": lateDefer, "readFailure": readFailure, "copyDiscard": copyDiscard, "copyBuffer": copyBuffer, "copyBuilder": copyBuilder,
	"copyFails": copyFails, "copyChecked": copyChecked, "readPart": readPart, "decodeLarge": decodeLarge, "decodeAll": decodeAll, "decodeThenDrain": decodeThenDrain, "copyFirst": func(url string) { copyFirst(url) }, "readAllWithLimit": readAllWithLimit, "decodeEmpty": decodeEmpty, "decodeError": func(url string) { decodeError(url) }, "readParts": readParts, "readLine": readLine,
	"canceledLiteral": canceledLiteral, "canceledOnPath": canceledOnPath, "neverCanceled": neverCanceled, "receivedDone": receivedDone, "inHandler": inHandler, "onlyBackground": onlyBackground,
	"readOneOfTwo": readOneOfTwo, "readChoice": readChoice, "readInHelper": readInHelper, "readInBranch": readInBranch,
	"endedBefore": endedBefore, "endedOnePath": endedOnePath, "endedOther": endedOther, "endedInHelper": endedInHelper, "endedInLoop": endedInLoop,
	"inSlice": inSlice, "inSliceClosed": inSliceClosed, "inSliceRead": inSliceRead, "releasedEarlier": releasedEarlier, "releasedEarlierByHelper": releasedEarlierByHelper, "releasedEarlierWithName": releasedEarlierWithName, "releasedEachRound": releasedEachRound,
	"methodValue": methodValue, "ignoredGet": ignoredGet, "ignoredHead": ignoredHead, "ignoredCanceled": ignoredCanceled, "ignoredBackground": ignoredBackground,
	"constructed": constructed, "constructedHead": constructedHead, "constructedCanceled": constructedCanceled, "constructedBackground": constructedBackground, "constructedEnded": constructedEnded, "constructedOwn": constructedOwn, "constructedChanged": constructedChanged, "constructedLater": constructedLater, "constructedEither": constructedEither, "constructedTwice": constructedTwice, "constructedCopy": constructedCopy, "constructedFixed": constructedFixed, "constructedChecked": constructedChecked, "constructedOuter": constructedOuter, "mixedA": mixedA, "mixedB": mixedB, "conditions": conditions, "givesHeads": givesHeads, "answered": answered, "answeredHead": answeredHead, "answeredGet": answeredGet, "sendsBoth": sendsBoth, "givesBackground": givesBackground, "givesCanceled": givesCanceled, "givesMethod": givesMethod, "emptyLength": emptyLength, "emptyBody": emptyBody, "noContentLength": noContentLength, "failedCall": failedCall,
	"lentAndKept": lentAndKept, "lentTwice": lentTwice, "lentBeforeDefer": lentBeforeDefer, "lentThenClosed": lentThenClosed, "lentThenDrained": lentThenDrained, "lentAndClosedOnPath": lentAndClosedOnPath, "lentByDefer": lentByDefer, "closedByDefer": closedByDefer, "lentBetween": lentBetween, "lentSwitched": lentSwitched, "lentShifted": lentShifted, "lentEmptyByDefer": lentEmptyByDefer, "lentByClass": lentByClass, "lentReturned": lentReturned, "lentNoContent": lentNoContent, "lentNoLength": lentNoLength, "lentNoBody": lentNoBody, "lentGivenStatus": lentGivenStatus, "lentClosedIfFailed": lentClosedIfFailed, "lentKeptElsewhere": lentKeptElsewhere, "lentForRead": lentForRead, "checkedKept": checkedKept, "checkedClosed": checkedClosed,
	"unrelatedCancel": unrelatedCancel, "helperCancels": helperCancels, "helperCancelsCopy": helperCancelsCopy, "helperCancelsMade": helperCancelsMade, "callerCancels": callerCancels, "callerNeverCancels": callerNeverCancels, "callerConstructs": callerConstructs, "tripperCancels": tripperCancels, "copiedNever": copiedNever, "copiedCanceled": copiedCanceled, "copiedHead": copiedHead, "otherPackage": otherPackage, "otherPackageCanceled": otherPackageCanceled,
	"otherScheme": otherScheme, "otherSchemeLater": otherSchemeLater, "otherSchemeByHelper": otherSchemeByHelper, "otherSchemeOfURL": otherSchemeOfURL, "otherHost": otherHost, "otherURL": otherURL, "otherHostHeader": otherHostHeader, "constructedOther": constructedOther, "sendsToOther": sendsToOther, "otherQuery": otherQuery, "otherSchemeOfCopy": otherSchemeOfCopy, "otherMethodOfCopy": otherMethodOfCopy, "otherURLFromBytes": otherURLFromBytes,
}

func methodValue(url string) { // likely, released: over the network
	client := &http.Client{Timeout: 20 * time.Millisecond}
	get := client.Get
	_, _ = get(url)
}

// A statement that ignores each result also gets a response.
func ignoredGet(url string) { // proven
	http.Get(url)
}

func ignoredHead(url string) { // none
	http.Head(url)
}

func ignoredCanceled(url string) { // none
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return
	}
	http.DefaultClient.Do(req)
}

func ignoredBackground(url string) { // proven
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return
	}
	http.DefaultClient.Do(req)
}

func ownTransport(url string) { // proven
	client := &http.Client{Transport: &http.Transport{MaxIdleConns: 1, IdleConnTimeout: time.Second}}
	_, _ = client.Get(url)
}

func clonedTransport(url string) { // likely: over the network
	transport := http.DefaultTransport.(*http.Transport).Clone()
	client := http.Client{Transport: transport}
	_, _ = client.Get(url)
}

func literalDial(url string) { // likely: over the network
	client := &http.Client{Transport: &http.Transport{Dial: func(network, addr string) (net.Conn, error) {
		return net.Dial(network, addr)
	}}}
	_, _ = client.Get(url)
}

func closedDial(url string) { // likely, released: over the network
	var conn net.Conn
	client := &http.Client{Transport: &http.Transport{Dial: func(network, addr string) (c net.Conn, err error) {
		conn, err = net.Dial(network, addr)
		return conn, err
	}}}
	_, _ = client.Get(url)
	conn.Close()
}

func canceledTransport(url string) { // likely, released: over the network
	transport := &http.Transport{}
	client := &http.Client{Transport: transport}
	req, _ := http.NewRequest("GET", url, nil)
	_, _ = client.Do(req)
	transport.CancelRequest(req)
}

func givenTransport(url string) {
	var conn net.Conn
	sendOver(&http.Transport{Dial: func(network, addr string) (c net.Conn, err error) {
		conn, err = net.Dial(network, addr)
		return conn, err
	}}, url)
	conn.Close()
}

func sendOver(transport *http.Transport, url string) { // likely: over the network
	client := &http.Client{Transport: transport}
	_, _ = client.Get(url)
}

func zeroLimit(url string) { // proven
	client := &http.Client{Timeout: 0, Transport: nil}
	_, _ = client.Get(url)
}

var limit = 100 * time.Millisecond

func anyLimit(url string) { // likely, released: over the network
	client := &http.Client{Timeout: limit}
	_, _ = client.Get(url)
}

func limitInLiteral(url string) { // likely, released: before the time limit
	client := &http.Client{}
	func() { client.Timeout = 100 * time.Millisecond }()
	_, _ = client.Get(url)
}

func limitThroughCopy(url string) { // likely, released: before the time limit
	client := &http.Client{}
	client2 := http.Client{Timeout: 100 * time.Millisecond}
	*client = client2
	_, _ = client.Get(url)
}

func setLimit(client *http.Client) { client.Timeout = 100 * time.Millisecond }

func changedByHelper(url string) { // likely, released: before the time limit
	client := &http.Client{}
	setLimit(client)
	_, _ = client.Get(url)
}

type api struct{ client *http.Client }

func newAPI() *api { return &api{client: &http.Client{}} }

func inField(url string) { // proven
	if a := newAPI(); a.client != nil {
		_, _ = a.client.Get(url)
	}
}

type limitedAPI struct{ client *http.Client }

func newLimitedAPI() *limitedAPI { return &limitedAPI{&http.Client{Timeout: 100 * time.Millisecond}} }

func limitedField(url string) { // likely, released: before the time limit
	_, _ = newLimitedAPI().client.Get(url)
}

type lateAPI struct{ client *http.Client }

func (a *lateAPI) limit() { a.client.Timeout = 100 * time.Millisecond }

func lateField(url string) { // likely, released: before the time limit
	a := &lateAPI{client: &http.Client{}}
	a.limit()
	_, _ = a.client.Get(url)
}

type valueAPI struct{ client http.Client }

func embeddedValue(url string) { // proven
	a := &valueAPI{}
	_, _ = a.client.Get(url)
}

type limitedValueAPI struct{ client http.Client }

func limitedValue(url string) { // likely, released: before the time limit
	a := &limitedValueAPI{client: http.Client{Timeout: 100 * time.Millisecond}}
	_, _ = a.client.Get(url)
}

type addressAPI struct{ client http.Client }

func addressField(url string) { // likely, released: before the time limit
	a := &addressAPI{}
	setLimit(&a.client)
	_, _ = a.client.Get(url)
}

type fromAPI struct{ client *http.Client }

type toAPI struct{ client *http.Client }

func convertedField(url string) { // likely, released: over the network
	a := &toAPI{client: &http.Client{}}
	from := struct{ client *http.Client }{&http.Client{Timeout: 100 * time.Millisecond}}
	*a = toAPI(from)
	_, _ = a.client.Get(url)
}

type exportedAPI struct{ Client *http.Client }

func exportedField(url string) { // proven
	a := &exportedAPI{Client: &http.Client{}}
	_, _ = a.Client.Get(url)
}

type givenAPI struct{ client *http.Client }

func newGiven(client *http.Client) *givenAPI { return &givenAPI{client} }

func givenField(url string) { // likely, released: before the time limit
	a := newGiven(&http.Client{Timeout: 100 * time.Millisecond})
	_, _ = a.client.Get(url)
}

var shared = &http.Client{Transport: &http.Transport{}}

func variable(url string) { // proven
	_, _ = shared.Get(url)
}

var Exported = &http.Client{}

func exportedVariable(url string) { // proven
	_, _ = Exported.Get(url)
}

var sharedLimited = http.Client{Timeout: 100 * time.Millisecond}

func limitedVariable(url string) { // likely, released: before the time limit
	_, _ = sharedLimited.Get(url)
}

var sharedChanged = &http.Client{}

func init() { sharedChanged = &http.Client{Timeout: 100 * time.Millisecond} }

func changedVariable(url string) { // likely, released: before the time limit
	_, _ = sharedChanged.Get(url)
}

func choice(url string) { // proven
	client := &http.Client{}
	if len(url) > 3 {
		client = &http.Client{}
	}
	_, _ = client.Get(url)
}

func limitedChoice(url string) { // likely, released: before the time limit
	client := &http.Client{}
	if len(url) > 3 {
		client = &http.Client{Timeout: 100 * time.Millisecond}
	}
	_, _ = client.Get(url)
}

func sendAs(client *http.Client, method, url string) (*http.Response, error) {
	if client == nil {
		client = &http.Client{}
	}
	req, err := http.NewRequest(method, url, nil)
	if err != nil || req == nil {
		return nil, err
	}
	return client.Do(req)
}

func sendAs2(method, url string) (*http.Response, error) { return sendAs(nil, method, url) }

func nilClient(url string) { // proven
	_, _ = sendAs2("GET", url)
}

func nilClientHead(url string) { // likely, released: not HEAD
	_, _ = sendAs2(askMethod, url)
}

func do(req *http.Request) (*http.Response, error) {
	req.Header.Set("X-Label", "1")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	return resp, nil
}

func do2(req *http.Request, label string) (*http.Response, error) { return do(req) }

func requestHelper(url string) { // proven
	req, _ := http.NewRequest("GET", url, nil)
	_, _ = do2(req, "a")
}

func requestHelperAny(url string) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sendWith2(ctx, url)
}

func sendWith2(ctx context.Context, url string) { // likely: context of the request
	req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
	_, _ = do2(req, "a")
}

func canceledHelper(url string) { // none
	ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
	_, _ = do2(req, "a")
}

// The helper sends a different request.
func detached(req *http.Request) (*http.Response, error) {
	return http.DefaultClient.Do(req.WithContext(context.WithoutCancel(req.Context())))
}

func canceledTwice(url string) { // likely
	ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
	_, _ = detached(req)
}

var askMethod = "HEAD"

func ask(req *http.Request) (*http.Response, error) {
	req.Method = askMethod
	return http.DefaultClient.Do(req)
}

func askThrough(req *http.Request) (*http.Response, error) { return ask(req) }

func headHelper(url string) { // likely, released: not HEAD
	req, _ := http.NewRequest("GET", url, nil)
	_, _ = askThrough(req)
}

func either(req, other *http.Request) (*http.Response, error) {
	if req.Host == "" {
		return http.DefaultClient.Do(req)
	}
	return http.DefaultClient.Do(other)
}

func mixedHelper(url string) { // likely
	ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
	other, _ := http.NewRequest("GET", url, nil)
	_, _ = either(req, other)
}

// The code reads the body only for one status.
func unreadPath(url string) { // proven
	resp, err := http.Get(url)
	if err != nil {
		return
	}
	if resp.StatusCode == http.StatusTeapot {
		io.ReadAll(resp.Body)
	}
	println(resp.Status)
}

// The function literal captures the variable of the response.
func lateDefer(url string) { // proven
	resp, err := http.Get(url)
	if err != nil {
		return
	}
	if resp.StatusCode < 100 || resp.StatusCode >= 200 {
		return
	}
	if _, err := io.ReadAll(resp.Body); err != nil {
		return
	}
	defer func() { resp.Body.Close() }()
}

// The connection of a response that ends too early is closed.
func readFailure(url string) { // none
	resp, err := http.Get(url + "/short")
	if err != nil {
		return
	}
	if _, err := io.ReadAll(resp.Body); err != nil {
		return
	}
	resp.Body.Close()
}

func copyDiscard(url string) { // none
	resp, err := http.Get(url + "/large")
	if err == nil {
		io.Copy(io.Discard, resp.Body)
	}
}

func copyBuilder(url string) { // none
	resp, err := http.Get(url + "/large")
	if err == nil {
		var data strings.Builder
		io.Copy(&data, resp.Body)
	}
}

func copyBuffer(url string) { // none
	resp, err := http.Get(url + "/large")
	if err == nil {
		var data bytes.Buffer
		io.Copy(&data, resp.Body)
	}
}

type full struct{}

func (full) Write([]byte) (int, error) { return 0, errors.New("full") }

func copyFails(url string) { // likely: to its end
	resp, err := http.Get(url + "/large")
	if err != nil {
		return
	}
	if _, err := io.Copy(full{}, resp.Body); err != nil {
		return
	}
	resp.Body.Close()
}

// The failure of the writer closes the body.
func copyChecked(url string) { // none
	resp, err := http.Get(url + "/large")
	if err != nil {
		return
	}
	if _, err := io.Copy(full{}, resp.Body); err != nil {
		resp.Body.Close()
	}
}

func readPart(url string) { // likely: to its end
	resp, err := http.Get(url + "/large")
	if err == nil {
		io.ReadAll(io.LimitReader(resp.Body, 10))
	}
}

func decodeLarge(url string) { // proven
	resp, err := http.Get(url + "/large")
	if err == nil {
		var v any
		json.NewDecoder(resp.Body).Decode(&v)
	}
}

// The second value is not JSON, so Decode fails before the end.
func decodeAll(url string) { // likely: to its end
	resp, err := http.Get(url + "/large")
	if err == nil {
		values := json.NewDecoder(resp.Body)
		for v := any(nil); values.Decode(&v) == nil; {
		}
	}
}

func readParts(url string) { // likely, released: to its end
	resp, err := http.Get(url + "/large")
	if err == nil {
		for range 2000 {
			io.CopyN(io.Discard, resp.Body, 1000)
		}
	}
}

// After an error of CopyN, the body is at its end.
func copyFirst(url string) error { // likely, released: to its end
	resp, err := http.Get(url + "/large")
	if err != nil {
		return err
	}
	if _, err = io.CopyN(io.Discard, resp.Body, 1024); err == nil {
		io.Copy(io.Discard, resp.Body)
	}
	return err
}

func readAllWithLimit(url string) { // likely, released: to its end
	resp, err := http.Get(url + "/large")
	if err == nil {
		io.ReadAll(io.LimitReader(resp.Body, math.MaxInt64))
	}
}

// The end of the body gives the error io.EOF.
func decodeEmpty(url string) { // likely, released
	resp, err := http.Get(url + "/large")
	if err != nil {
		return
	}
	var v any
	if err := json.NewDecoder(resp.Body).Decode(&v); errors.Is(err, io.EOF) {
		return
	}
	resp.Body.Close()
}

func decodeError(url string) error { // proven
	resp, err := http.Get(url + "/large")
	if err != nil {
		return err
	}
	var v struct{ Names []string }
	if err := json.NewDecoder(resp.Body).Decode(&v); err != nil {
		return fmt.Errorf("cannot read %s: %w", url, err)
	}
	println(len(v.Names))
	return nil
}

func decodeThenDrain(url string) { // none
	resp, err := http.Get(url + "/large")
	if err == nil {
		var v any
		json.NewDecoder(resp.Body).Decode(&v)
		io.Copy(io.Discard, resp.Body)
	}
}

func readLine(url string) { // likely: to its end
	resp, err := http.Get(url + "/large")
	if err == nil {
		bufio.NewReader(resp.Body).ReadString('\n')
	}
}

func readOneOfTwo(url string) { // proven
	first, err := http.Get(url)
	if err != nil {
		return
	}
	defer first.Body.Close()
	second, err := http.Get(url)
	if err != nil {
		return
	}
	io.ReadAll(first.Body)
	println(second.Status)
}

func readChoice(url string) { // likely
	first, err := http.Get(url)
	if err != nil {
		return
	}
	defer first.Body.Close()
	second, err := http.Get(url)
	if err != nil {
		return
	}
	body := first.Body
	if len(url) > 1000 {
		body = second.Body
	}
	io.ReadAll(body)
}

// The helper gives a response without a connection.
func getRead(url string) (*http.Response, error) {
	resp, err := http.Get(url)
	if err != nil {
		return nil, err
	}
	io.ReadAll(resp.Body)
	return resp, nil
}

func readInHelper(url string) { // none
	resp, err := getRead(url)
	if err == nil {
		println(resp.Status)
	}
}

// Only one status has a complete read.
func readInBranch(url string) { // proven
	resp, err := http.Get(url)
	if err != nil {
		return
	}
	if resp.StatusCode == http.StatusForbidden {
		io.ReadAll(resp.Body)
		return
	}
	println(resp.Status)
}

func readBefore(url string) { // none
	resp, err := http.Get(url)
	if err != nil {
		return
	}
	io.ReadAll(resp.Body)
	if resp.StatusCode == http.StatusTeapot {
		println(resp.Status)
	}
}

func requestCancel(url string) { // likely, released: context of the request
	req, _ := http.NewRequest("GET", url, nil)
	stop := make(chan struct{})
	req.Cancel = stop
	_, _ = http.DefaultClient.Do(req)
	close(stop)
}

func discard(url string) { _, _ = http.Get(url) } // proven

func status(url string) { // proven
	resp, err := http.Get(url)
	if err != nil || resp.StatusCode == 200 {
		return
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)
}

func ownClient(url string) { // proven
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return nil }}
	req, err := http.NewRequest(http.MethodPost, url, nil)
	if err != nil {
		return
	}
	_, _ = client.Do(req)
}

func get(url string) (*http.Response, error) { return http.Get(url) }

func helper(url string) { // proven
	resp, err := get(url)
	if err == nil {
		println(resp.Status)
	}
}

func background(url string) { // proven
	req, _ := http.NewRequestWithContext(context.WithValue(context.Background(), "key", 1), "GET", url, nil)
	_, _ = http.DefaultClient.Do(req)
}

func readAll(url string) { // none
	resp, err := http.Get(url)
	if err != nil {
		return
	}
	io.ReadAll(resp.Body)
}

func anyMethod(url string) { send("HEAD", url) }

func send(method, url string) { // likely
	req, _ := http.NewRequest(method, url, nil)
	_, _ = http.DefaultClient.Do(req)
}

// One caller gives a different method.
func sendEither(method, url string) { // proven by sendsBoth
	req, _ := http.NewRequest(method, url, nil)
	_, _ = http.DefaultClient.Do(req)
}

func sendsBoth(url string) {
	sendEither("HEAD", url)
	sendEither("GET", url)
}

func build(method, url string) (*http.Request, error) {
	if url == "" {
		return nil, errors.New("no URL")
	}
	req, err := http.NewRequest(method, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	return req, nil
}

func buildWith(ctx context.Context, url string) (*http.Request, error) {
	return http.NewRequestWithContext(ctx, "GET", url, nil)
}

func constructed(url string) { // proven
	req, _ := build("GET", url)
	_, _ = http.DefaultClient.Do(req)
}

func constructedHead(url string) { // none
	req, _ := build("HEAD", url)
	_, _ = http.DefaultClient.Do(req)
}

func constructedCanceled(url string) { // none
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, _ := buildWith(ctx, url)
	_, _ = http.DefaultClient.Do(req)
}

func constructedBackground(url string) { // proven
	req, _ := buildWith(context.Background(), url)
	_, _ = http.DefaultClient.Do(req)
}

func newEnded(url string) (*http.Request, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
	defer cancel()
	return http.NewRequestWithContext(ctx, "GET", url, nil)
}

func constructedEnded(url string) { // likely, released: context of the request
	req, _ := newEnded(url)
	_, _ = http.DefaultClient.Do(req)
}

func newOwn(url string) *http.Request {
	req, _ := http.NewRequestWithContext(context.Background(), "GET", url, nil)
	return req
}

func constructedOwn(url string) { // proven
	_, _ = http.DefaultClient.Do(newOwn(url))
}

func newChanged(method, url string) (*http.Request, error) {
	req, err := http.NewRequest(method, url, nil)
	if err != nil {
		return nil, err
	}
	req.Method = askMethod
	return req, nil
}

func constructedChanged(url string) { // likely, released: not HEAD
	req, _ := newChanged("GET", url)
	_, _ = http.DefaultClient.Do(req)
}

func constructedLater(url string) { // likely, released: not HEAD
	req, _ := build("GET", url)
	req.Method = askMethod
	_, _ = http.DefaultClient.Do(req)
}

func newEither(url string) (*http.Request, error) {
	if len(url) > 1 {
		return http.NewRequest("HEAD", url, nil)
	}
	return http.NewRequest("GET", url, nil)
}

func constructedEither(url string) { // likely, released
	req, _ := newEither(url)
	_, _ = http.DefaultClient.Do(req)
}

func newStopped(url string) (*http.Request, error) {
	if len(url) == 1 {
		return http.NewRequest("GET", url, nil)
	}
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, err
	}
	stop := make(chan struct{})
	req.Cancel = stop
	time.AfterFunc(50*time.Millisecond, func() { close(stop) })
	return req, nil
}

func constructedCopy(url string) { // likely, released
	req, _ := newStopped(url)
	_, _ = http.DefaultClient.Do(req.WithContext(context.Background()))
}

// The rule does not follow a method that the function examines.
func newChecked(method, url string) (*http.Request, error) {
	if method == "" {
		return nil, errors.New("no method")
	}
	return http.NewRequest(method, url, nil)
}

func constructedChecked(url string) { // likely: not HEAD
	req, _ := newChecked("GET", url)
	_, _ = http.DefaultClient.Do(req)
}

func newFixed(method, url string) (*http.Request, error) {
	if method != "HEAD" {
		return nil, errors.New("only HEAD")
	}
	return http.NewRequest(method, url, nil)
}

func constructedFixed(url string) { // likely, released: not HEAD
	req, err := newFixed("GET", url)
	if err != nil {
		return
	}
	_, _ = http.DefaultClient.Do(req)
}

func outerRequest(ctx context.Context, method, url string) { // likely
	req, _ := http.NewRequestWithContext(ctx, method, url, nil)
	get := func() (*http.Request, error) { return req, nil }
	same, _ := get()
	_, _ = http.DefaultClient.Do(same)
}

func constructedOuter(url string) { outerRequest(context.Background(), "HEAD", url) }

// No call gives both a method with a body and a context that does not end.
func mixed(ctx context.Context, method, url string) { // likely
	req, _ := http.NewRequestWithContext(ctx, method, url, nil)
	_, _ = http.DefaultClient.Do(req)
}

func mixedA(url string) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	mixed(ctx, "GET", url)
}

func mixedB(url string) { mixed(context.Background(), "HEAD", url) }

func conditions(url string) {
	for _, method := range []string{"GET", "HEAD"} {
		dep.OnlyHead(method, url)
		dep.SwitchHead(method, url)
		dep.FoldHead(method, url)
		dep.HeadInHelper(method, url)
		dep.HeadInCaller(method, url)
		dep.NewUnexported().SendHidden(method, url)
	}
}

func givesClient(url string) {
	dep.SendOver(&http.Client{}, url)
	dep.NewAPI(http.Client{}).Send(url)
	(&dep.OpenAPI{Client: &http.Client{}}).Send(url)
}

func givesLimited(url string) {
	client := &http.Client{Timeout: 100 * time.Millisecond}
	dep.OnlyLimited(client, url)
	hidden.SendIn(client, url)
	(&hidden.InAPI{Client: client}).Ask(url)
}

func givesHeads(url string) { dep.NewUnexported().SendHidden("HEAD", url) }

func answer(method, url string) (*http.Response, error) {
	req, err := http.NewRequest(method, url, nil)
	if err != nil {
		return nil, err
	}
	return http.DefaultClient.Do(req)
}

func answered(url string) { // likely, released: not HEAD
	_, _ = answer(askMethod, url)
}

func answeredHead(url string) { // none
	_, _ = answer("HEAD", url)
}

func answeredGet(url string) { // proven
	_, _ = answer("GET", url)
}

func newOuter(path, url string) (*http.Request, error) { return build("POST", url+path) }

func constructedTwice(url string) { // proven
	req, _ := newOuter("/a", url)
	_, _ = http.DefaultClient.Do(req)
}

func givesBackground(url string) { dep.SendWith(context.Background(), url) }

func givesCanceled(url string) {
	ctx, cancel := context.WithCancel(context.Background())
	dep.SendWith(ctx, url)
	cancel()
}

func givesMethod(url string) {
	dep.Send("GET", url)
	dep.Exported{}.SendAny("GET", url)
}

// No connection waits for a body without content.
func emptyLength(url string) { // none
	resp, err := http.Get(url + "/none")
	if err != nil || resp.ContentLength == 0 {
		return
	}
	resp.Body.Close()
}

func emptyBody(url string) { // none
	resp, err := http.Get(url + "/none")
	if err != nil || resp.Body == http.NoBody {
		return
	}
	resp.Body.Close()
}

func noContentLength(url string) { // none
	resp, err := http.Get(url + "/none")
	if err != nil || resp.StatusCode == http.StatusNotModified || resp.StatusCode == http.StatusNoContent {
		return
	}
	resp.Body.Close()
}

func failedCall(url string) { // none
	resp, err := http.Get("http://127.0.0.1:0")
	if err != nil {
		return
	}
	resp.Body.Close()
}

func timeLimit(url string) { // likely, released: before the time limit
	client := &http.Client{Timeout: 100 * time.Millisecond}
	_, _ = client.Get(url)
}

func anyContext(url string) {
	ctx, cancel := context.WithCancel(context.Background())
	sendWith(ctx, url)
	cancel()
}

func sendWith(ctx context.Context, url string) { // likely
	req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
	_, _ = http.DefaultClient.Do(req)
}

func canceled(url string) { // none
	ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
	_, _ = http.DefaultClient.Do(req)
}

func noContent(url string) { // none
	resp, err := http.Get(url + "/none")
	if err != nil || resp.StatusCode == http.StatusNoContent {
		return
	}
	resp.Body.Close()
}

func closed(url string) { // none
	resp, err := http.Get(url)
	if err == nil {
		resp.Body.Close()
	}
}

// A server without TLS gives no response to these requests.
func otherScheme(url string) { // likely: changes the address
	req, _ := http.NewRequest("GET", url, nil)
	req.URL.Scheme = "https"
	_, _ = http.DefaultClient.Do(req)
}

func otherSchemeLater(url string) { // likely: changes the address
	req, _ := http.NewRequest("GET", url, nil)
	target := req.URL
	same := req
	_ = same.URL
	target.Scheme = "https"
	_, _ = http.DefaultClient.Do(req)
}

func useTLS(req *http.Request) { req.URL.Scheme = "https" }

func otherSchemeByHelper(url string) { // likely: changes the address
	req, _ := http.NewRequest("GET", url, nil)
	useTLS(req)
	_, _ = http.DefaultClient.Do(req)
}

func setScheme(u *neturl.URL) { u.Scheme = "https" }

func otherSchemeOfURL(url string) { // likely: changes the address
	req, _ := http.NewRequest("GET", url, nil)
	setScheme(req.URL)
	_, _ = http.DefaultClient.Do(req)
}

func otherHost(url string) { // likely: changes the address
	req, _ := http.NewRequest("GET", url, nil)
	req.URL.Host = "127.0.0.1:1"
	_, _ = http.DefaultClient.Do(req)
}

func otherHostHeader(url string) { // proven
	req, _ := http.NewRequest("GET", url, nil)
	req.Host = "other.example.com"
	_, _ = http.DefaultClient.Do(req)
}

func otherURL(url string) { // likely: changes the address
	req, _ := http.NewRequest("GET", url, nil)
	req.URL = &neturl.URL{Scheme: "http", Host: "127.0.0.1:1"}
	_, _ = http.DefaultClient.Do(req)
}

func newTLS(url string) *http.Request {
	req, _ := http.NewRequest("GET", url, nil)
	req.URL.Scheme = "https"
	return req
}

func constructedOther(url string) { // likely: changes the address
	_, _ = http.DefaultClient.Do(newTLS(url))
}

func doTLS(req *http.Request) (*http.Response, error) {
	req.URL.Scheme = "https"
	return http.DefaultClient.Do(req)
}

func sendsToOther(url string) { // likely: changes the address
	req, _ := http.NewRequest("GET", url, nil)
	_, _ = doTLS(req)
}

func otherSchemeOfCopy(url string) { // likely: changes the address
	req, _ := http.NewRequest("GET", url, nil)
	same := *req
	same.URL.Scheme = "https"
	_, _ = http.DefaultClient.Do(req)
}

// gotcha does not follow the pointers of a copy.
func otherMethodOfCopy(url string) { // likely: changes the address
	req, _ := http.NewRequest("GET", url, nil)
	other := *req
	other.Method = "HEAD"
	_, _ = http.DefaultClient.Do(req)
}

func otherURLFromBytes(url string) { // likely: changes the address
	req, _ := http.NewRequest("GET", url, nil)
	_ = req.URL.UnmarshalBinary([]byte("https://127.0.0.1:1/"))
	_, _ = http.DefaultClient.Do(req)
}

func otherQuery(url string) { // proven
	req, _ := http.NewRequest("GET", url, nil)
	query := req.URL.Query()
	query.Set("page", "2")
	req.URL.RawQuery = query.Encode()
	req.Header.Set("X-Host", req.URL.Host)
	_, _ = http.DefaultClient.Do(req)
}

func setHead(req *http.Request) { req.Method = "HEAD" }

func headed(url string) { // likely
	req, _ := http.NewRequest("GET", url, nil)
	setHead(req)
	_, _ = http.DefaultClient.Do(req)
}

func label(req *http.Request) { req.Header.Set("X-Label", req.Method) }

func labeled(url string) { // proven
	req, _ := http.NewRequest("GET", url, nil)
	label(req)
	_, _ = http.DefaultClient.Do(req)
}

func canceledLiteral(url string) { // none
	ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
	defer func() { cancel() }()
	req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
	_, _ = http.DefaultClient.Do(req)
}

func canceledOnPath(url string) { // none
	ctx, cancel := context.WithCancel(context.Background())
	req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode == http.StatusOK {
		cancel()
		return
	}
	resp.Body.Close()
	cancel()
}

func neverCanceled(url string) { // proven
	ctx, cancel := context.WithCancel(context.Background())
	req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		cancel()
		return
	}
	if resp.StatusCode == http.StatusOK {
		return
	}
	resp.Body.Close()
	cancel()
}

func receivedDone(url string) { // none
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(10*time.Millisecond, cancel)
	req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
	_, _ = http.DefaultClient.Do(req)
	<-ctx.Done()
}

func inHandler(url string) { // none
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		req, _ := http.NewRequestWithContext(r.Context(), "GET", url, nil)
		_, _ = http.DefaultClient.Do(req)
	}))
	defer server.Close()
	resp, err := http.Get(server.URL)
	if err == nil {
		resp.Body.Close()
	}
}

func onlyBackground(url string) { askWith(context.Background(), url) }

func askWith(ctx context.Context, url string) { // proven by onlyBackground
	req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
	_, _ = http.DefaultClient.Do(req)
}

// The connections accumulate while the loop runs.
func canceledLoop(url string) { // likely
	for range 3 {
		ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
		_, _ = http.DefaultClient.Do(req)
	}
}

func retried(url string) { // none
	ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
	defer cancel()
	for range 3 {
		req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			continue
		}
		println(resp.Status)
		return
	}
}

func closedLoop(url string) { // none
	ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
	defer cancel()
	for range 3 {
		req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return
		}
		if resp.StatusCode == http.StatusTeapot {
			return
		}
		resp.Body.Close()
	}
}

// Only the first response of the loop is closed.
func closedFirst(url string) { // likely
	other := &http.Response{Body: http.NoBody}
	for i := range 3 {
		ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return
		}
		r := other
		if i == 0 {
			r = resp
		}
		r.Body.Close()
	}
}

func endedBefore(url string) { // none
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
	_, _ = http.DefaultClient.Do(req)
}

func endedOnePath(url string) { // likely, released: ended before the call
	ctx, cancel := context.WithCancel(context.Background())
	if len(url) > 3 {
		cancel()
	}
	req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
	_, _ = http.DefaultClient.Do(req)
}

func endedOther(url string) { // proven
	other, cancel := context.WithCancel(context.Background())
	cancel()
	req, _ := http.NewRequestWithContext(context.WithoutCancel(other), "GET", url, nil)
	_, _ = http.DefaultClient.Do(req)
}

func endedInHelper(url string) { // none
	ctx, cancel := context.WithCancel(context.Background())
	req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
	cancel()
	_, _ = do(req)
}

func endedInLoop(url string) { // proven
	for range 3 {
		ctx, cancel := context.WithCancel(context.Background())
		req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
		resp, err := http.DefaultClient.Do(req)
		if err == nil && resp.StatusCode == http.StatusOK {
			return
		}
		cancel()
	}
}

// An other context ends at the return.
func getOther(url string) (*http.Response, error) {
	_, cancel := context.WithCancel(context.Background())
	defer cancel()
	return http.Get(url)
}

func unrelatedCancel(url string) { // proven
	resp, err := getOther(url)
	if err == nil {
		println(resp.Status)
	}
}

func getCanceled(url string) (*http.Response, error) {
	ctx, cancel := context.WithCancel(context.Background())
	defer func() { cancel() }()
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, err
	}
	return http.DefaultClient.Do(req)
}

func helperCancels(url string) { // none
	resp, err := getCanceled(url)
	if err == nil {
		println(resp.Status)
	}
}

func getCopy(url string) (*http.Response, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
	defer cancel()
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, err
	}
	req = req.WithContext(ctx)
	return http.DefaultClient.Do(req)
}

func helperCancelsCopy(url string) { // none
	resp, err := getCopy(url)
	if err == nil {
		println(resp.Status)
	}
}

func newRequest(ctx context.Context, url string) (*http.Request, error) {
	return http.NewRequestWithContext(ctx, "GET", url, nil)
}

func getMade(url string) (*http.Response, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
	defer cancel()
	req, err := newRequest(ctx, url)
	if err != nil {
		return nil, err
	}
	return http.DefaultClient.Do(req)
}

func helperCancelsMade(url string) { // none
	resp, err := getMade(url)
	if err == nil {
		println(resp.Status)
	}
}

func getWith(ctx context.Context, url string) (*http.Response, error) {
	req, err := newRequest(ctx, url)
	if err != nil {
		return nil, err
	}
	return http.DefaultClient.Do(req)
}

func getIn(ctx context.Context, url string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, err
	}
	return http.DefaultClient.Do(req)
}

func getIn2(ctx context.Context, url string) (*http.Response, error) {
	return getIn(context.WithValue(ctx, "key", 1), url)
}

func callerCancels(url string) { // none
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	resp, err := getIn2(ctx, url)
	if err == nil {
		println(resp.Status)
	}
}

func callerNeverCancels(url string) { // proven
	resp, err := getIn2(context.Background(), url)
	if err == nil {
		println(resp.Status)
	}
}

func callerConstructs(url string) { // proven
	resp, err := getWith(context.Background(), url)
	if err == nil {
		println(resp.Status)
	}
}

func getTripped(url string, over http.RoundTripper) (*http.Response, error) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, err
	}
	return over.RoundTrip(req)
}

func tripperCancels(url string) { // none
	resp, err := getTripped(url, http.DefaultTransport)
	if err == nil {
		println(resp.Status)
	}
}

func copiedNever(url string) { // proven
	ctx, cancel := context.WithCancel(context.Background())
	req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
	_, _ = http.DefaultClient.Do(req.WithContext(context.Background()))
	cancel()
}

func copiedCanceled(url string) { // none
	ctx, cancel := context.WithCancel(context.Background())
	req, _ := http.NewRequest("GET", url, nil)
	_, _ = http.DefaultClient.Do(req.Clone(ctx))
	cancel()
}

func copiedHead(url string) { // likely, released: not HEAD
	req, _ := http.NewRequest("GET", url, nil)
	req.Method = askMethod
	_, _ = http.DefaultClient.Do(req.WithContext(context.Background()))
}

func otherPackage(url string) { // likely
	resp, err := dep.Get(context.Background(), url)
	if err == nil {
		println(resp.Status)
	}
}

func getThere(url string) (*http.Response, error) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	return dep.Get(ctx, url)
}

func otherPackageCanceled(url string) { // none
	resp, err := getThere(url)
	if err == nil {
		println(resp.Status)
	}
}

func inSlice(url string) { // proven
	var all []*http.Response
	for range 2 {
		resp, err := http.Get(url)
		if err != nil {
			return
		}
		all = append(all, resp)
	}
	for _, resp := range all {
		println(resp.Status)
	}
}

func inSliceClosed(url string) { // none
	var all []*http.Response
	for range 2 {
		resp, err := http.Get(url)
		if err != nil {
			return
		}
		all = append(all, resp)
	}
	for _, resp := range all {
		resp.Body.Close()
	}
}

// The deferred calls of the earlier rounds do not close the response of the last one.
func releasedEarlier(url string) { // proven
	for i := range 2 {
		resp, err := http.Get(url)
		if err != nil || i == 1 {
			return
		}
		defer resp.Body.Close()
	}
}

func releasedEarlierByHelper(url string) { // proven
	for i := range 2 {
		resp, err := http.Get(url)
		if err != nil || i == 1 {
			return
		}
		defer closeResponse(resp)
	}
}

func closeNamed(resp *http.Response, name string) {
	println(name)
	resp.Body.Close()
}

func releasedEarlierWithName(url string) { // proven
	for i := range 2 {
		resp, err := http.Get(url)
		if err != nil || i == 1 {
			return
		}
		defer closeNamed(resp, "first")
	}
}

func releasedEachRound(url string) { // none
	for i := range 2 {
		resp, err := http.Get(url)
		if err != nil {
			return
		}
		defer resp.Body.Close()
		if i == 1 {
			return
		}
	}
}

func inSliceRead(url string) { // none
	var all []*http.Response
	for range 2 {
		if resp, err := http.Get(url); err == nil {
			all = append(all, resp)
		}
	}
	for _, resp := range all {
		io.ReadAll(resp.Body)
	}
}

// Functions that get the response or its body from the function that sent the request.
func statusError(resp *http.Response) error {
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	return nil
}

func statusErrorTwice(resp *http.Response) error { return statusError(resp) }

func closeResponse(resp *http.Response) {
	if resp != nil && resp.Body != nil {
		resp.Body.Close()
	}
}

func closeReader(body io.Closer) { body.Close() }

func drain(body io.Reader) { io.Copy(io.Discard, body) }

func closeIfFailed(resp *http.Response) error {
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return errors.New(resp.Status)
	}
	return nil
}

func readFirst(resp *http.Response) { resp.Body.Read(make([]byte, 1)) }

var lastResponse *http.Response

func keepResponse(resp *http.Response) { lastResponse = resp }

func sameResponse(resp *http.Response) *http.Response { return resp }

func hasNoContent(resp *http.Response) bool { return resp.StatusCode == http.StatusNoContent }

func hasNoLength(resp *http.Response) bool { return resp.ContentLength == 0 }

func hasNoBody(resp *http.Response) bool { return resp.Body == http.NoBody }

func lentAndKept(url string) { // proven
	resp, err := http.Get(url)
	if err != nil {
		return
	}
	if err := statusError(resp); err != nil {
		println(err.Error())
	}
}

func lentTwice(url string) { // proven
	resp, err := http.Get(url)
	if err != nil {
		return
	}
	if statusErrorTwice(resp) != nil {
		resp.Body.Close()
	}
}

func lentBeforeDefer(url string) { // none
	resp, err := http.Get(url)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	if err := statusError(resp); err != nil {
		println(err.Error())
	}
}

func lentThenClosed(url string) { // none
	resp, err := http.Get(url)
	if err != nil {
		return
	}
	if err := statusError(resp); err != nil {
		closeResponse(resp)
		return
	}
	closeReader(resp.Body)
}

func lentThenDrained(url string) { // none
	resp, err := http.Get(url)
	if err != nil {
		return
	}
	_ = statusError(resp)
	drain(resp.Body)
}

func lentAndClosedOnPath(url string) { // likely: can be false
	resp, err := http.Get(url)
	if err != nil {
		return
	}
	if url == "" {
		closeResponse(resp)
	}
}

// The pair shows that the rule examines a deferred function: only closeResponse closes the body.
func lentByDefer(url string) { // proven
	resp, err := http.Get(url)
	if err != nil {
		return
	}
	defer statusError(resp)
}

func closedByDefer(url string) { // none
	resp, err := http.Get(url)
	if err != nil {
		return
	}
	defer closeResponse(resp)
	_ = statusError(resp)
}

func lentReturned(url string) { // none
	resp, err := http.Get(url)
	if err != nil {
		return
	}
	sameResponse(resp).Body.Close()
}

func hasStatus(resp *http.Response, status int) bool { return resp.StatusCode == status }

func lentNoContent(url string) { // none
	resp, err := http.Get(url + "/none")
	if err != nil || hasNoContent(resp) {
		return
	}
	resp.Body.Close()
}

func lentNoLength(url string) { // none
	resp, err := http.Get(url + "/none")
	if err != nil || hasNoLength(resp) {
		return
	}
	resp.Body.Close()
}

func lentNoBody(url string) { // none
	resp, err := http.Get(url + "/none")
	if err != nil || hasNoBody(resp) {
		return
	}
	resp.Body.Close()
}

func isBetween(resp *http.Response) bool { return resp.StatusCode > 203 && resp.StatusCode < 205 }

func lentBetween(url string) { // none
	resp, err := http.Get(url + "/none")
	if err != nil || isBetween(resp) {
		return
	}
	resp.Body.Close()
}

func isShifted(resp *http.Response) bool { return resp.StatusCode-200 == 4 }

func lentShifted(url string) { // none
	resp, err := http.Get(url + "/none")
	if err != nil || isShifted(resp) {
		return
	}
	resp.Body.Close()
}

func setEmpty(resp *http.Response, empty *bool) {
	if resp.StatusCode == http.StatusNoContent {
		*empty = true
	}
}

// A deferred function can also tell its answer.
func isEmptyByDefer(resp *http.Response) (empty bool) {
	defer setEmpty(resp, &empty)
	return false
}

func lentEmptyByDefer(url string) { // none
	resp, err := http.Get(url + "/none")
	if err != nil || isEmptyByDefer(resp) {
		return
	}
	resp.Body.Close()
}

func isOtherClass(resp *http.Response) bool { return resp.StatusCode/100 != 2 }

func lentByClass(url string) { // likely: can be true
	resp, err := http.Get(url)
	if err != nil || isOtherClass(resp) {
		return
	}
	resp.Body.Close()
}

// The client gives no other status below 200 to the code, and the body of this one is the connection.
func isInformational(resp *http.Response) bool { return resp.StatusCode < http.StatusOK }

func lentSwitched(url string) { // likely: can be true
	resp, err := http.Get(url + "/switch")
	if err != nil || isInformational(resp) {
		return
	}
	resp.Body.Close()
}

func lentGivenStatus(url string) { // none
	resp, err := http.Get(url + "/none")
	if err != nil || hasStatus(resp, http.StatusNoContent) {
		return
	}
	resp.Body.Close()
}

func lentClosedIfFailed(url string) { // none
	resp, err := http.Get(url)
	if err != nil || closeIfFailed(resp) != nil {
		return
	}
	resp.Body.Close()
}

func lentKeptElsewhere(url string) { // none
	resp, err := http.Get(url)
	if err != nil {
		return
	}
	keepResponse(resp)
	lastResponse.Body.Close()
}

// The function possibly reads the complete body, so the rule gives no finding.
func lentForRead(url string) { // none
	resp, err := http.Get(url)
	if err != nil {
		return
	}
	readFirst(resp)
	io.ReadAll(resp.Body)
}

// checkedGet gives the response to its callers, after a function examined it.
func checkedGet(url string) (*http.Response, error) {
	resp, err := http.Get(url)
	if err != nil {
		return nil, err
	}
	if err := statusError(resp); err != nil {
		closeResponse(resp)
		return nil, err
	}
	return resp, nil
}

func checkedKept(url string) { // proven
	resp, err := checkedGet(url)
	if err == nil {
		println(resp.Status)
	}
}

func checkedClosed(url string) { // none
	resp, err := checkedGet(url)
	if err == nil {
		closeResponse(resp)
	}
}
`

// Other modules cannot import this package, so its callers are the ones in the module.
const responsesInternal = `package hidden

import "net/http"

func SendIn(client *http.Client, url string) { // likely, released: over the network by givesLimited
	_, _ = client.Get(url)
}

type InAPI struct{ Client *http.Client }

func (a *InAPI) Ask(url string) { // likely, released: over the network by givesLimited
	_, _ = a.Client.Get(url)
}

func sendPlain(client *http.Client, url string) { // proven by givesPlain
	_, _ = client.Get(url)
}

func SendPlain(url string) { sendPlain(&http.Client{}, url) }
`

const responsesDep = `package dep

import (
	"context"
	"net/http"
	"strings"
)

func Get(ctx context.Context, url string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, err
	}
	return http.DefaultClient.Do(req)
}

// Each caller can give a context that does not end.
func SendWith(ctx context.Context, url string) { // proven by givesBackground
	req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
	_, _ = http.DefaultClient.Do(req)
}

func Send(method, url string) { // proven by givesMethod
	req, _ := http.NewRequest(method, url, nil)
	_, _ = http.DefaultClient.Do(req)
}

func OnlyHead(method, url string) { // likely
	if method != "HEAD" {
		return
	}
	req, _ := http.NewRequest(method, url, nil)
	_, _ = http.DefaultClient.Do(req)
}

func SwitchHead(method, url string) { // likely
	switch method {
	case "GET", "POST":
		return
	}
	req, _ := http.NewRequest(method, url, nil)
	_, _ = http.DefaultClient.Do(req)
}

func FoldHead(method, url string) { // likely
	if !strings.EqualFold(method, "HEAD") {
		return
	}
	req, _ := http.NewRequest(method, url, nil)
	_, _ = http.DefaultClient.Do(req)
}

func newHead(method, url string) *http.Request {
	if method != "HEAD" {
		panic("only HEAD")
	}
	req, _ := http.NewRequest(method, url, nil)
	return req
}

func HeadInHelper(method, url string) { // likely
	defer func() { recover() }()
	_, _ = http.DefaultClient.Do(newHead(method, url))
}

func HeadInCaller(method, url string) {
	if method == "HEAD" {
		sendMethod(method, url)
	}
}

func sendMethod(method, url string) { // likely
	req, _ := http.NewRequest(method, url, nil)
	_, _ = http.DefaultClient.Do(req)
}

func SendOver(client *http.Client, url string) { // proven by givesClient
	_, _ = client.Get(url)
}

func OnlyLimited(client *http.Client, url string) { // likely, released: over the network by givesLimited
	if client.Timeout > 0 {
		_, _ = client.Get(url)
	}
}

type API struct{ client http.Client }

func NewAPI(client http.Client) *API { return &API{client: client} }

func (a *API) Send(url string) { // proven by givesClient
	_, _ = a.client.Get(url)
}

type OpenAPI struct{ Client *http.Client }

func (a *OpenAPI) Send(url string) { // proven by givesClient
	_, _ = a.Client.Get(url)
}

type unexported struct{}

func NewUnexported() *unexported { return &unexported{} }

// The rule does not know if a different package gets the object.
func (*unexported) SendHidden(method, url string) { // likely
	req, _ := http.NewRequest(method, url, nil)
	_, _ = http.DefaultClient.Do(req)
}

type Exported struct{}

func (Exported) SendAny(method, url string) { // proven by givesMethod
	req, _ := http.NewRequest(method, url, nil)
	_, _ = http.DefaultClient.Do(req)
}

func SendCanceled(ctx context.Context, url string) { // none
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
	_, _ = http.DefaultClient.Do(req)
}
`

// responseRun prints the names of the functions that keep connections. Each function has its own server, which counts them.
const responseRun = `package main

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestConnections(t *testing.T) {
	for name, f := range functions {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var kept atomic.Int32
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/none":
					w.WriteHeader(http.StatusNoContent)
					return
				case "/switch":
					w.Header().Set("Upgrade", "test")
					w.Header().Set("Connection", "Upgrade")
					w.WriteHeader(http.StatusSwitchingProtocols)
					return
				case "/short":
					w.Header().Set("Content-Length", "1000")
				}
				fmt.Fprintln(w, "{}")
				if r.URL.Path == "/large" {
					w.Write(make([]byte, 1<<20))
				}
			}))
			server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
				switch state {
				case http.StateNew:
					kept.Add(1)
				case http.StateClosed:
					kept.Add(-1)
				}
			}
			server.Start()
			for range 10 {
				f(server.URL)
			}
			for range 100 {
				time.Sleep(20 * time.Millisecond)
				http.DefaultClient.CloseIdleConnections()
				if kept.Load() <= 0 {
					return
				}
			}
			if kept.Load() >= 10 {
				fmt.Print("\nKEEPS ", name, "\n") // one write, because println of a function can stop in the middle of a line
			}
		})
	}
}
`

// TestResponsesKeepConnections compares the confidence of http-body-leak with what really occurs: each function with a proven finding
// keeps a connection for each call, and a function without a finding keeps none.
func TestResponsesKeepConnections(t *testing.T) {
	t.Parallel()
	dir := clitest.WriteModule(t, map[string]string{"main.go": responses, "main_test.go": responseRun, "dep/dep.go": responsesDep, "internal/hidden/hidden.go": responsesInternal})
	cmd := exec.Command("go", "test", "-count=1", "-vet=off", "-parallel=32", "-v", ".")
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	compareKept(t, responses+responsesDep+responsesInternal, string(out), clitest.JSONReportIn(t, dir, "--enable=http-body-leak", "./...").Findings)
}

// compareKept compares the comments of the functions in source with the findings, and with output, which has a line such as "KEEPS name" for each
// function that keeps something. For "proven by run", the function run calls the function.
func compareKept(t *testing.T, source, output string, list []report.Finding) {
	t.Helper()
	findings := make(map[string]report.Finding) // by the name of the function
	for _, f := range list {
		findings[f.Struct[strings.LastIndex(f.Struct, ".")+1:]] = f
	}
	for line := range strings.Lines(source) {
		decl, want, ok := strings.Cut(line, " // ")
		name, isFunc := strings.CutPrefix(decl, "func ")
		if !ok || !isFunc {
			continue
		}
		if strings.HasPrefix(name, "(") {
			_, name, _ = strings.Cut(name, ") ")
		}
		name, _, _ = strings.Cut(name, "(")
		want, runner, _ := strings.Cut(strings.TrimSpace(want), " by ")
		want, assumption, _ := strings.Cut(want, ": ")
		want, released := strings.CutSuffix(want, ", released")
		f := findings[name]
		if f.Confidence != want && (f.Confidence != "" || want != "none") {
			t.Errorf("%s: the confidence is %q, want %q; assumptions %q", name, f.Confidence, want, f.Assumptions)
		}
		if assumption != "" && (len(f.Assumptions) != 1 || !strings.Contains(f.Assumptions[0], assumption)) {
			t.Errorf("%s: the assumptions are %q, want only one with %q", name, f.Assumptions, assumption)
		}
		if runner == "" {
			runner = name
		}
		keeps := slices.Contains(strings.Split(output, "\n"), "KEEPS "+runner)
		if keeps != (want == report.ConfidenceProven) && (want != report.ConfidenceLikely || released) {
			t.Errorf("%s: want %s, but the function keeps its resource: %v", name, want, keeps)
		}
	}
}

// TestDefaultClient checks which changes of the default client prevent a proof. Each case is a program, because a change is valid for each
// request of the program.
func TestDefaultClient(t *testing.T) {
	t.Parallel()
	const send = `package main

import (
	"net/http"
	"time"
)

const limit = 100 * time.Millisecond

func setLimit(c *http.Client) { c.Timeout = limit }

func get(url string) { _, _ = http.Get(url) }

func own(url string) {
	client := &http.Client{}
	_, _ = client.Get(url)
}
`
	const likely, proven = report.ConfidenceLikely, report.ConfidenceProven
	for name, tc := range map[string]struct{ code, get, own string }{
		"own":       {`setLimit(&http.Client{})`, proven, proven},
		"setting":   {`http.DefaultClient.Timeout = limit`, likely, proven},
		"field":     {`b := &struct{ c *http.Client }{http.DefaultClient}; b.c.Timeout = limit`, likely, proven},
		"slice":     {`list := []*http.Client{http.DefaultClient}; list[0].Timeout = limit`, likely, proven},
		"argument":  {`setLimit(http.DefaultClient)`, likely, proven},
		"address":   {`p := &http.DefaultClient; func() { *p = &http.Client{Timeout: limit} }()`, likely, proven},
		"exchange":  {`func(p *http.RoundTripper) { *p = http.NewFileTransport(nil) }(&http.DefaultTransport)`, likely, likely},
		"type":      {`type copied http.Client; c := (*copied)(http.DefaultClient); c.Timeout = limit`, likely, proven},
		"types":     {`type copied http.Transport; t := (*copied)(http.DefaultTransport.(*http.Transport)); t.DisableKeepAlives = true`, likely, likely},
		"closure":   {`c := http.DefaultClient; func() { c.Timeout = limit }()`, likely, proven},
		"method":    {`f := http.DefaultTransport.(*http.Transport).RegisterProtocol; f("mem", http.NewFileTransport(nil))`, likely, likely},
		"variable":  {`other = http.DefaultClient; other.Timeout = limit`, likely, proven},
		"content":   {`other = http.DefaultClient; *other = http.Client{Timeout: limit}`, likely, proven},
		"transport": {`http.DefaultTransport.(*http.Transport).DisableKeepAlives = true`, proven, proven},
		"dial":      {`http.DefaultTransport.(*http.Transport).DialContext = nil`, likely, likely},
		"protocol":  {`http.DefaultTransport.(*http.Transport).RegisterProtocol("mem", http.NewFileTransport(nil))`, likely, likely},
		"replaced":  {`http.DefaultTransport = http.NewFileTransport(nil)`, likely, likely},
		"clone":     {`t := http.DefaultTransport.(*http.Transport).Clone(); t.DisableKeepAlives = true`, proven, proven},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			dir := clitest.WriteModule(t, map[string]string{"main.go": send + "\nvar other *http.Client\n\nfunc main() {\n\t" + tc.code + "\n\tget(\"\")\n\town(\"\")\n}\n"})
			got := make(map[string]string)
			for _, f := range clitest.JSONReportIn(t, dir, "--enable=http-body-leak", ".").Findings {
				got[f.Struct] = f.Confidence
			}
			if got["get"] != tc.get || got["own"] != tc.own {
				t.Errorf("the confidence is %q, want %s for get and %s for own", got, tc.get, tc.own)
			}
		})
	}
}

// TestLeakUnderConditions checks that a leak is proven only if a run gets to the request.
func TestLeakUnderConditions(t *testing.T) {
	t.Parallel()
	const code = `package demo

import "net/http"

type options struct{ mode int }

func get(url string, o *options) {
	if o.mode == 1 {
		if o.mode == MODE {
			_, _ = http.Get(url)
		}
	}
}

func Get(url string, mode int) { get(url, &options{mode}) }
`
	for mode, want := range map[string]string{"1": report.ConfidenceProven, "2": report.ConfidenceLikely} {
		dir := clitest.WriteModule(t, map[string]string{"demo.go": strings.Replace(code, "MODE", mode, 1)})
		if got := clitest.JSONReportIn(t, dir, "--enable=http-body-leak", ".").Findings; len(got) != 1 || got[0].Confidence != want {
			t.Errorf("mode %s: the findings are %v, want one with %s", mode, got, want)
		}
	}
}

// TestNilResults checks which uses of a nil result are proven.
func TestNilResults(t *testing.T) {
	t.Parallel()
	const code = `package main

import (
	"errors"
	"log"
	"net/http"
	"os"
)

type item struct{ key string }

func (i *item) name() string { return i.key }

func (i *item) id() string { return prefix + key(i) }

func (i *item) safe() (s string) {
	defer func() { recover() }()
	return i.key
}

func key(i *item) string {
	if i == nil {
		return ""
	}
	return i.key
}

var (
	prefix   = "item-"
	errEmpty = errors.New("empty")
	list     []*item
)

func pop() (*item, error) {
	key, err := os.ReadFile("item")
	if err != nil {
		return nil, err
	}
	return &item{string(key)}, nil
}

// peek always fails, because no code sets the list.
func peek() (*item, error) {
	if len(list) == 0 {
		return nil, errEmpty
	}
	return list[0], nil
}

func main() {
	logged("")
	stat("")
	one("")
	two("")
	oneError("")
	oneState("")
	three("")
	transport(nil)
}

func logged(url string) string {
	resp, err := http.Get(url)
	if err != nil {
		log.Println(err)
	}
	return resp.Status // proven
}

func stat(path string) bool {
	info, err := os.Stat(path)
	if os.IsNotExist(err) {
		return false
	}
	return info.IsDir() // proven
}

func one(string) string {
	i, err := pop()
	if err != nil {
		log.Println(err)
	}
	return i.key // proven
}

func two(string) string {
	i, err := pop()
	if err != nil {
		log.Println(err)
	}
	return i.name() // proven
}

func three(string) string {
	i, err := pop()
	if err != nil {
		log.Println(err)
	}
	return i.safe()
}

func oneState(string) string {
	i, err := peek()
	if err != nil {
		log.Println(err)
	}
	return i.key // proven
}

func oneError(string) string {
	i, err := peek()
	if errors.Is(err, os.ErrNotExist) {
		return ""
	}
	return i.key // likely
}

func transport(rt http.RoundTripper) string {
	resp, err := rt.RoundTrip(nil)
	if err != nil {
		log.Println(err)
	}
	return resp.Status // likely
}
`
	dir := clitest.WriteModule(t, map[string]string{"main.go": code})
	got := make(map[int]string)
	for _, f := range clitest.JSONReportIn(t, dir, "--enable=use-after-error", ".").Findings {
		got[f.Line] = f.Confidence
	}
	for i, line := range strings.Split(code, "\n") {
		_, want, _ := strings.Cut(line, " // ")
		if got[i+1] != want {
			t.Errorf("line %d: the confidence is %q, want %q: %s", i+1, got[i+1], want, line)
		}
	}
}

// TestResponseOfTestServer tests that a finding in a _test.go file is proven only if the code expects a body.
func TestResponseOfTestServer(t *testing.T) {
	t.Parallel()
	const source = `package main

import (
	"io"
	"net/http"
)

func status(url string) bool {
	resp, err := http.Get(url)
	return err == nil && resp.StatusCode == 200
}

func discard(url string) {
	_, _ = http.Get(url)
}

func closesOnPath(url string) {
	resp, err := http.Get(url)
	if err != nil || resp.StatusCode != 200 {
		return
	}
	resp.Body.Close()
}

func readsOnPath(url string) {
	resp, err := http.Get(url)
	if err != nil || resp.StatusCode != 200 {
		return
	}
	_, _ = io.ReadAll(resp.Body)
}
`
	dir := clitest.WriteModule(t, map[string]string{"main.go": "package main\n\nfunc main() {}\n", "main_test.go": source})
	findings := make(map[string]report.Finding)
	for _, f := range clitest.JSONReportIn(t, dir, "--enable=http-body-leak", "--include-tests", "./...").Findings {
		findings[f.Struct[strings.LastIndex(f.Struct, ".")+1:]] = f
	}
	for name, want := range map[string]string{"status": "likely", "discard": "likely", "closesOnPath": "likely", "readsOnPath": "proven"} {
		f := findings[name]
		if f.Confidence != want || want == "likely" && (len(f.Assumptions) != 1 || !strings.Contains(f.Assumptions[0], "sends a body")) {
			t.Errorf("%s: the confidence is %q with %q, want %q", name, f.Confidence, f.Assumptions, want)
		}
	}
}
