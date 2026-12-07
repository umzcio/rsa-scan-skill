key = OpenSSL::PKey::RSA.new(2048)
ec = OpenSSL::PKey::EC.generate("secp384r1")
