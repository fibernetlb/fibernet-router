package main

import("errors";"net/netip";"reflect";"unicode/utf8")

// Notes never participate in routing, filtering or generated command text.
type ItemNotes struct {
 Comment string `json:"comment,omitempty"`
 PrefixComments map[string]map[string]string `json:"prefixComments,omitempty"`
}
func validateItemNotes(c Config)error{
 notesType:=reflect.TypeOf(ItemNotes{})
 var walk func(reflect.Value)error
 walk=func(v reflect.Value)error{
  if v.Type()==notesType{
   n:=v.Interface().(ItemNotes);if !utf8.ValidString(n.Comment)||utf8.RuneCountInString(n.Comment)>512{return errors.New("comments support at most 512 characters")}
   if len(n.PrefixComments)>16{return errors.New("too many subnet comment fields")}
   for field,rows:=range n.PrefixComments{if len(field)<1||len(field)>32||len(rows)>8192{return errors.New("invalid subnet comment field or more than 8,192 comments")};for key,text:=range rows{p,e:=netip.ParsePrefix(key);if e!=nil||!p.Addr().Is4()||p!=p.Masked()||!utf8.ValidString(text)||utf8.RuneCountInString(text)>512{return errors.New("subnet comments require canonical IPv4 CIDRs and at most 512 characters")}}};return nil
  }
  switch v.Kind(){case reflect.Struct:for i:=0;i<v.NumField();i++{if err:=walk(v.Field(i));err!=nil{return err}};case reflect.Slice:for i:=0;i<v.Len();i++{if err:=walk(v.Index(i));err!=nil{return err}}}
  return nil
 }
 return walk(reflect.ValueOf(c))
}
func sameWithoutItemNotes(a,b any)bool{
 var strip func(reflect.Value)reflect.Value
 strip=func(v reflect.Value)reflect.Value{
  if v.Type()==reflect.TypeOf(ItemNotes{}){return reflect.Zero(v.Type())}
  switch v.Kind(){case reflect.Struct:out:=reflect.New(v.Type()).Elem();out.Set(v);for i:=0;i<v.NumField();i++{if out.Field(i).CanSet(){out.Field(i).Set(strip(v.Field(i)))}};return out
  case reflect.Slice:if v.IsNil(){return v};out:=reflect.MakeSlice(v.Type(),v.Len(),v.Len());for i:=0;i<v.Len();i++{out.Index(i).Set(strip(v.Index(i)))};return out}
  return v
 }
 return reflect.DeepEqual(strip(reflect.ValueOf(a)).Interface(),strip(reflect.ValueOf(b)).Interface())
}
