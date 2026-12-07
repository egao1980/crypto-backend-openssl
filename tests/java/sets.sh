# Fixture sets for check.sh: check GOLD-FILE DIR GLOB... / verify GOLD-FILE DIR MANIFEST
check java-gold.sexp java '*cert.der' '*key*.der' csr.der '*.p12'
for d in made-native made-lisp; do
  check java-gold.sexp "$d" '*cert.der' '*key*.der' csr.der '*.p12'
  verify java-verify.sexp "$d" manifest.txt
done
