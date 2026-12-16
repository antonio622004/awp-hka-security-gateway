package hka.zugang;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import org.keycloak.common.util.Time;
import org.keycloak.crypto.Algorithm;
import org.keycloak.crypto.SignatureProvider;
import org.keycloak.jose.jws.JWSBuilder;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.services.Urls;

/**
 * Weg 3: Keycloak meldet sich mit einem eigenen kurzen JWT bei OpenBao an (JWT-Rolle {@code keycloak}), statt mit
 * einem langen Token aus einer Datei.
 *
 * <p>Signiert mit dem aktiven RS256-Schlüssel des Realms (OpenBao kennt dessen öffentlichen Schlüssel). Feste
 * {@code aud} und {@code sub}, die kein Token einer Person hat; 30 s gültig, eigene {@code jti}. Die Rolle in OpenBao
 * gibt dafür ein Token, das genau einmal {@code transit/encrypt/p-*} darf.
 */
final class BaoAusweis {

    static final String AUDIENCE = "openbao-keycloak";
    static final String SUBJECT = "hka-zugang-keycloak";
    static final int SEKUNDEN = 30;

    private BaoAusweis() {
    }

    static String bauen(KeycloakSession session, RealmModel realm) {
        long jetzt = Time.currentTime();
        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("iss", Urls.realmIssuer(session.getContext().getUri().getBaseUri(), realm.getName()));
        claims.put("aud", AUDIENCE);
        claims.put("sub", SUBJECT);
        claims.put("iat", jetzt);
        claims.put("nbf", jetzt);
        claims.put("exp", jetzt + SEKUNDEN);
        claims.put("jti", UUID.randomUUID().toString());
        return new JWSBuilder().type("JWT").jsonContent(claims)
                .sign(session.getProvider(SignatureProvider.class, Algorithm.RS256).signer());
    }
}
