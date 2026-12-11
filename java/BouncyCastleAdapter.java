// Copyright (C) 2026 Stacks Open Internet Foundation
// SPDX-License-Identifier: GPL-3.0-or-later

import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.HexFormat;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonNull;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.gson.JsonPrimitive;
import org.bouncycastle.crypto.CipherParameters;
import org.bouncycastle.crypto.CryptoException;
import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters;
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters;
import org.bouncycastle.crypto.params.ParametersWithContext;
import org.bouncycastle.crypto.params.ParametersWithRandom;
import org.bouncycastle.crypto.prng.FixedSecureRandom;
import org.bouncycastle.crypto.signers.MLDSASigner;

/** One-shot JSON adapter for Bouncy Castle's lightweight pure ML-DSA API. */
public final class BouncyCastleAdapter {
    private static final HexFormat HEX = HexFormat.of();

    /** Decode an octet string from the shared adapter protocol. */
    private static byte[] bytes(JsonObject request, String field) {
        return HEX.parseHex(request.get(field).getAsString());
    }

    /** Sign with a seed-derived key or verify the supplied packed key and signature. */
    private static JsonElement run(MLDSAParameters params, JsonObject request) throws CryptoException {
        byte[] context = bytes(request, "context");
        byte[] message = bytes(request, "message");
        boolean sign = switch (request.get("op").getAsString()) {
            case "sign" -> true;
            case "verify" -> false;
            default -> throw new IllegalArgumentException("unknown operation");
        };

        CipherParameters key;
        MLDSAPrivateKeyParameters sk = null;
        if (sign) {
            sk = new MLDSAPrivateKeyParameters(params, bytes(request, "seed"));
            key = request.has("rnd")
                ? new ParametersWithRandom(sk, new FixedSecureRandom(bytes(request, "rnd")))
                : sk;
        } else {
            byte[] pk = bytes(request, "pk");
            try {
                key = new MLDSAPublicKeyParameters(params, pk);
            } catch (IllegalArgumentException ex) {
                if ("'encoding' has invalid length".equals(ex.getMessage())) return new JsonPrimitive(false);
                throw ex;
            }
        }

        MLDSASigner signer = new MLDSASigner();
        try {
            signer.init(sign, new ParametersWithContext(key, context));
        } catch (IllegalArgumentException ex) {
            if (context.length > 255 && "context too long".equals(ex.getMessage())) {
                return sign ? JsonNull.INSTANCE : new JsonPrimitive(false);
            }
            throw ex;
        }
        signer.update(message, 0, message.length);
        if (!sign) return new JsonPrimitive(signer.verifySignature(bytes(request, "sig")));

        JsonObject answer = new JsonObject();
        answer.addProperty("pk", HEX.formatHex(sk.getPublicKey()));
        answer.addProperty("sk", HEX.formatHex(sk.getEncoded()));
        answer.addProperty("sig", HEX.formatHex(signer.generateSignature()));
        return answer;
    }

    /** Process the batch in request order for the selected parameter set. */
    public static void main(String[] args) throws CryptoException {
        MLDSAParameters params = switch (args[0]) {
            case "44" -> MLDSAParameters.ml_dsa_44;
            case "65" -> MLDSAParameters.ml_dsa_65;
            case "87" -> MLDSAParameters.ml_dsa_87;
            default -> throw new IllegalArgumentException("unknown ML-DSA parameter set");
        };
        var reader = new InputStreamReader(System.in, StandardCharsets.UTF_8);
        var answers = new JsonArray();
        for (JsonElement request : JsonParser.parseReader(reader).getAsJsonArray()) {
            answers.add(run(params, request.getAsJsonObject()));
        }
        System.out.println(answers);
    }
}
