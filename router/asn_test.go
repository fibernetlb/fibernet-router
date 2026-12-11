package main

import(
 "context"
 "encoding/json"
 "errors"
 "io"
 "net/http"
 "net/http/httptest"
 "os"
 "strconv"
 "strings"
 "testing"
 "time"
)

func TestASNPrefixAggregation(t *testing.T){
 got,err:=canonicalASNPrefixes([]string{"157.240.1.0/24","157.240.0.0/16","31.13.64.0/18","157.240.0.0/16"});if err!=nil||len(got)!=2{t.Fatal(got,err)}
 for _,s:=range []string{"0.0.0.0/0","::/0","bad"}{if _,err:=canonicalASNPrefixes([]string{s});err==nil{t.Fatal("unsafe provider prefix accepted",s)}}
}
func TestASNMetadataValidation(t *testing.T){
 m:=ASNMatch{DestinationASNs:[]uint32{32934}};if validateASNMatch(m)==nil{t.Fatal("unresolved ASN accepted")}
 m.DestinationASNResolvedAt=time.Now().UTC().Format(time.RFC3339);if err:=validateASNMatch(m);err!=nil{t.Fatal(err)}
 for _,ids:=range [][]uint32{{0},{4294967295},{32934,32934},make([]uint32,17)}{if validateASNList(ids)==nil{t.Fatal("invalid ASN list accepted",ids)}}
 c:=combinedNATFixture();c.SourceNATRules[0].ASNMatch=m;if err:=validateSourceNAT(c);err!=nil{t.Fatal(err)}
 if got:=allPolicyRules(c);len(got)!=1||len(got[0].DestinationASNs)!=1{t.Fatal("combined rule lost ASN metadata",got)}
 c.SourceNATRules[0].Destinations=nil;if validateSourceNAT(c)==nil{t.Fatal("ASN metadata accidentally enabled all-destination NAT")}
}
func TestASNAPIAndCache(t *testing.T){
 calls:=0;s:=Server{Engine:&Engine{Dir:t.TempDir()},ASNFetch:func(ctx context.Context,asn uint32)(ASNPrefixResult,error){calls++;if asn==1{return ASNPrefixResult{},errors.New("provider unavailable")};return ASNPrefixResult{ASN:asn,Prefixes:[]string{"157.240.0.0/16","157.240.1.0/24"},FetchedAt:time.Now().UTC(),DataAt:time.Now().UTC(),Provider:"test"},nil}}
 request:=func(body string)(int,map[string]json.RawMessage){w:=httptest.NewRecorder();r:=httptest.NewRequest("POST","/api/asn-prefixes",strings.NewReader(body));if !s.asnAPI(w,r){t.Fatal("API unhandled")};var doc map[string]json.RawMessage;if err:=json.Unmarshal(w.Body.Bytes(),&doc);err!=nil{t.Fatal(err)};return w.Code,doc}
 status,doc:=request(`{"sourceASNs":[32934],"destinationASNs":[32934]}`);if status!=200||calls!=1{t.Fatal(status,doc,calls)}
 var src []string;json.Unmarshal(doc["sourcePrefixes"],&src);if len(src)!=1||src[0]!="157.240.0.0/16"{t.Fatal(src)}
 if status,_=request(`{"destinationASNs":[32934]}`);status!=200||calls!=1{t.Fatal("cache miss",status,calls)}
 if status,_=request(`{"destinationASNs":[32934],"refresh":true}`);status!=200||calls!=2{t.Fatal("explicit refresh failed",status,calls)}
 if status,_=request(`{"destinationASNs":[1],"refresh":true}`);status!=502{t.Fatal("provider failure was not reported",status)}
 for _,body:=range []string{`{}`,`{"destinationASNs":[0]}`,`{"destinationASNs":[32934,32934]}`,`{"destinationASNs":["AS32934"]}`,`{"url":"http://127.0.0.1"}`}{if status,_=request(body);status!=400{t.Fatal("invalid lookup accepted",body,status)}}
 s.ASNMu.Lock();status,_=request(`{"destinationASNs":[32934]}`);s.ASNMu.Unlock();if status!=409{t.Fatal("concurrent lookup not bounded")}
}
func TestSourceNATASNPrefixCapacity(t *testing.T){
 c:=sourceNATFixture();r:=&c.SourceNATRules[0];r.Source="";r.SourceASNs=[]uint32{32934};r.SourceASNResolvedAt=time.Now().UTC().Format(time.RFC3339)
 for i:=0;i<100;i++{r.Sources=append(r.Sources,"157.240."+strconv.Itoa(i)+".0/24")}
 if err:=validateSourceNAT(c);err!=nil{t.Fatal(err)}
}
func TestASNLive(t *testing.T){
 if os.Getenv("NATDECK_ASN_LIVE")!="1"{t.Skip("explicit opt-in required for provider lookup")}
 ctx,cancel:=context.WithTimeout(context.Background(),20*time.Second);defer cancel()
 r,err:=fetchASNPrefixes(ctx,32934);if err!=nil{t.Fatal(err)};if len(r.Prefixes)<10{t.Fatal(r)};t.Logf("AS%d: %d nonoverlapping current IPv4 prefixes, provider snapshot %s",r.ASN,len(r.Prefixes),r.DataAt.Format(time.RFC3339))
}
type asnRoundTrip func(*http.Request)(*http.Response,error)
func(f asnRoundTrip)RoundTrip(r *http.Request)(*http.Response,error){return f(r)}
func TestASNProviderSnapshotFiltering(t *testing.T){
 old:=asnHTTPClient;defer func(){asnHTTPClient=old}()
 now:=time.Now().UTC().Truncate(time.Second);stamp:=now.Format(time.RFC3339);withdrawn:=now.Add(-time.Hour).Format(time.RFC3339)
 body:=`{"status":"ok","data":{"resource":"32934","query_endtime":"`+stamp+`","prefixes":[{"prefix":"157.240.0.0/16","timelines":[{"endtime":"`+stamp+`"}]},{"prefix":"157.240.1.0/24","timelines":[{"endtime":"`+stamp+`"}]},{"prefix":"31.13.64.0/18","timelines":[{"endtime":"`+withdrawn+`"}]},{"prefix":"2a03:2880::/32","timelines":[{"endtime":"`+stamp+`"}]}]}}`
 asnHTTPClient=&http.Client{Transport:asnRoundTrip(func(r *http.Request)(*http.Response,error){if r.URL.Host!="stat.ripe.net"||r.URL.Query().Get("resource")!="AS32934"{t.Fatal(r.URL)};return &http.Response{StatusCode:200,Body:io.NopCloser(strings.NewReader(body))},nil})}
 got,err:=fetchASNPrefixes(context.Background(),32934);if err!=nil||len(got.Prefixes)!=1||got.Prefixes[0]!="157.240.0.0/16"{t.Fatal(got,err)}
 body=strings.Replace(body,`"resource":"32934"`,`"resource":"15169"`,1);if _,err:=fetchASNPrefixes(context.Background(),32934);err==nil{t.Fatal("wrong ASN response accepted")}
}
func TestKernelASNSnapshotOfflineRestore(t *testing.T){
 e:=kernelEngine(t);mustRun(t,cmd("ip","link","add","lan0","type","dummy"));mustRun(t,cmd("ip","link","set","lan0","up"))
 c:=sourceNATFixture();r:=&c.SourceNATRules[0];r.Source="";r.Sources=[]string{"157.240.0.0/16"};r.Destinations=[]string{"8.8.8.0/24"};r.Egress=[]string{"eth0"};r.ASNMatch=ASNMatch{SourceASNs:[]uint32{32934},DestinationASNs:[]uint32{15169},SourceASNResolvedAt:time.Now().UTC().Format(time.RFC3339),DestinationASNResolvedAt:time.Now().UTC().Format(time.RFC3339)}
 if _,err:=e.apply(c);err!=nil{t.Fatal(err)};keepForTest(t,e)
 text:=mustRun(t,cmd("nft","-s","list","table","ip",sourceNATTable));if !strings.Contains(text,"157.240.0.0/16")||!strings.Contains(text,"8.8.8.0/24"){t.Fatal(text)}
 mustRun(t,cmd("nft","delete","table","ip",sourceNATTable));if err:=e.restoreManaged();err!=nil{t.Fatal(err)}
 if len(e.Current.SourceNATRules[0].SourceASNs)!=1||len(e.Current.SourceNATRules[0].DestinationASNs)!=1{t.Fatal("ASN metadata lost on restore")}
 if restored:=mustRun(t,cmd("nft","-s","list","table","ip",sourceNATTable));restored!=text{t.Fatal("offline restore changed ASN packet matching")}
}
