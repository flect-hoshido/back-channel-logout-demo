package com.auth0.example.service;

import java.net.URL;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;

@Slf4j
@Service
@RequiredArgsConstructor
public class JwtValidatorService {
    @Value("${auth0.domain}")
    private String auth0Domain;

    @Value("${auth0.client-id}")
    private String clientId;

    public JWTClaimsSet validateLogoutToken(String logoutToken) throws Exception {
        String jwksUrl = String.format("https://%s/.well-known/jwks.json", auth0Domain);

        SignedJWT signedJWT = SignedJWT.parse(logoutToken);
        JWKSet jwkSet = JWKSet.load(new URL(jwksUrl));
        JWK jwk = jwkSet.getKeyByKeyId(signedJWT.getHeader().getKeyID());

        if (jwk == null || !jwk.getAlgorithm().equals(JWSAlgorithm.RS256)) {
            throw new JOSEException("JWKが見つからないかアルゴリズムが不正です");
        }

        RSASSAVerifier verifier = new RSASSAVerifier(((RSAKey) jwk).toRSAPublicKey());
        if (!signedJWT.verify(verifier)) {
            throw new JOSEException("JWTの署名検証に失敗しました");
        }

        JWTClaimsSet claims = signedJWT.getJWTClaimsSet();
        log.info("バックチャネルログアウトトークンのクレーム: {}", claims.toJSONObject());

        if (!claims.getAudience().contains(clientId)) {
            throw new SecurityException("クライアントIDが一致しません");
        }

        Object events = claims.getClaim("events");
        if (events == null || !events.toString().contains("backchannel-logout")) {
            throw new SecurityException("不正なイベントタイプです");
        }

        return claims;
    }
}
