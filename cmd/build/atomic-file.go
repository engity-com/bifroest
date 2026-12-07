package main

import "github.com/engity-com/bifroest/internal/build/fileutil"

func replaceFileAtomically(from, to string) error { return fileutil.Replace(from, to) }
