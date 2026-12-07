package main

func main() {
	k, _ := rsa.GenerateKey(rand.Reader, 3072)
	e, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	x, _ := ecdh.X25519().GenerateKey(rand.Reader)
	p, _ := ecdh.P256().GenerateKey(rand.Reader)
	_, _, _ = ed25519.GenerateKey(rand.Reader)
	dk, _ := mlkem.GenerateKey768()
	dk2, _ := mlkem.GenerateKey1024()
}
