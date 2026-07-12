import { createHash, createPrivateKey, sign } from "node:crypto"
import { readFileSync, writeFileSync } from "node:fs"

const RP_ID = "wallet.example.test"
const ORIGIN = "https://wallet.example.test"

function clientData(challenge) {
  return Buffer.from(
    JSON.stringify({ type: "webauthn.get", challenge, origin: ORIGIN, crossOrigin: false }),
  )
}

function authenticatorData(signCount) {
  const counter = Buffer.alloc(4)
  counter.writeUInt32BE(signCount)
  return Buffer.concat([createHash("sha256").update(RP_ID).digest(), Buffer.from([0x05]), counter])
}

function assertion(statePath, challenge, credentialId, outputPath, signCountText) {
  const signCount = Number(signCountText)
  if (!Number.isInteger(signCount) || signCount < 0) throw new TypeError("invalid sign count")
  const state = JSON.parse(readFileSync(statePath, "utf8"))
  const privateKey = createPrivateKey({ key: state.privateJwk, format: "jwk" })
  const data = clientData(challenge)
  const authData = authenticatorData(signCount)
  const signedData = Buffer.concat([authData, createHash("sha256").update(data).digest()])
  writeFileSync(
    outputPath,
    `${JSON.stringify({
      credentialId,
      assertionResponse: {
        id: state.credentialId,
        rawId: state.credentialId,
        response: {
          clientDataJSON: data.toString("base64url"),
          authenticatorData: authData.toString("base64url"),
          signature: sign("sha256", signedData, privateKey).toString("base64url"),
        },
        clientExtensionResults: {},
        type: "public-key",
      },
    })}\n`,
  )
}

const [command, ...args] = process.argv.slice(2)
switch (command) {
  case "assertion":
    assertion(args[0], args[1], args[2], args[3], args[4])
    break
  default:
    throw new TypeError(`unknown live wallet payload command: ${command}`)
}
