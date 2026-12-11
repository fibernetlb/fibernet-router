package main

import "errors"

var errConfigurationRevision = errors.New("saved configuration changed while saving; your draft was kept. Review it again before applying")
