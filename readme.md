[![Release](https://jitpack.io/v/umjammer/vavi-crypto-sandbox.svg)](https://jitpack.io/#umjammer/vavi-crypto-sandbox)
[![Java CI](https://github.com/umjammer/vavi-crypto-sandbox/actions/workflows/maven.yml/badge.svg)](https://github.com/umjammer/vavi-crypto-sandbox/actions/workflows/maven.yml)
[![CodeQL](https://github.com/umjammer/vavi-crypto-sandbox/actions/workflows/codeql-analysis.yml/badge.svg)](https://github.com/umjammer/vavi-crypto-sandbox/actions/workflows/codeql-analysis.yml)
![Java](https://img.shields.io/badge/Java-17-b07219)

# vavi-crypto-sandbox

<img alt="logo" src="src/test/resources/duke_digital_key.png" width="160" />

 * windows certifications
 * Camellia
 * Eniguma
 * [KIRK](https://github.com/jpcsp/jpcsp) (the PSP crypto engine, as a jca/jce provider)

## Install

 * [maven](https://jitpack.io/#umjammer/vavi-crypto-sandbox)

## Usage

 - [camellia](src/test/java/vavi/crypto/camellia/CamelliaTest.java)
 - [enigma](src/test/java/vavi/crypto/enigma/EnigmaTest.java)

## References

 * [Java Security for the Enterprise (jstk)](http://www.j2ee-security.net/)
 * https://github.com/opengl-8080/enigma
 * [KIRK](https://www.psdevwiki.com/psp/KIRK), [kirk-engine](https://github.com/ProximaV/kirk-engine-full)

### Tech-Know

#### How to ignore JCA signed jar checker

 * use [instrumentation](src/test/resources/VaviInstrumentation.properties)
 * just for test, **DON'T** use for production

### License

 * [Camellia](http://info.isl.ntt.co.jp/crypt/camellia/index.html)
```
This is a Crypto engine for Camellia(java implementation).

 License: BSD
 version: 1.0.1

For inquires regarding of Camellia, please access here.
  http://info.isl.ntt.co.jp/crypt/camellia/index.html
```

## TODO

 * ~~enigma (doesn't work)~~ nice gemini3!
 * rococoa
   * ~~notification~~ ... [vavi-apps-hub](https://github.com/umjammer/vavi-apps-hub)
   * keychain (cyberduck/core/dylib)
     * https://github.com/conormcd/osx-keychain-java
 * jna platform contains CFxxx
 * ~~libkirk [jpcsp](https://github.com/jpcsp/jpcsp)~~
 * ~~INSTRUMENTATION BECOMES NOT WORKING AFTER java17~~

---

<sub>image designed by @umjammer, drawn by nano banana</sub>
