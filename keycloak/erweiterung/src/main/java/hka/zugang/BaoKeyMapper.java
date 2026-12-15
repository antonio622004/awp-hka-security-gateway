package hka.zugang;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.List;

import org.keycloak.models.ClientSessionContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.ProtocolMapperModel;
import org.keycloak.models.UserSessionModel;
import org.keycloak.protocol.oidc.mappers.AbstractOIDCProtocolMapper;
import org.keycloak.protocol.oidc.mappers.OIDCAccessTokenMapper;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.representations.AccessToken;

/**
 * Claim {@code bao_key} = {@code p-} + die ersten 32 Hex-Zeichen von sha256(sub).
 *
 * <p>Berechnet, nicht aus einem Attribut: Niemand kann den Wert setzen oder ändern. Nur im Access-Token und nur,
 * wenn dessen {@code aud} {@code zugang} enthält (nicht im ID-Token, Userinfo oder bei der Introspection). Läuft nach
 * dem Audience-Mapper (höhere Priorität), damit {@code aud} schon feststeht.
 */
public final class BaoKeyMapper extends AbstractOIDCProtocolMapper implements OIDCAccessTokenMapper {

    public static final String PROVIDER_ID = "hka-bao-key";
    static final String CLAIM = "bao_key";
    static final String AUDIENCE = "zugang";

    @Override
    public String getId() {
        return PROVIDER_ID;
    }

    @Override
    public String getDisplayType() {
        return "bao_key (Zugang)";
    }

    @Override
    public String getDisplayCategory() {
        return TOKEN_MAPPER_CATEGORY;
    }

    @Override
    public String getHelpText() {
        return "Schlüsselname der Person für OpenBao: p- + sha256(sub)[:32]; nur im Access-Token mit aud=zugang.";
    }

    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
        return List.of();
    }

    @Override
    public int getPriority() {
        return 100;
    }

    @Override
    public AccessToken transformAccessToken(AccessToken token, ProtocolMapperModel model, KeycloakSession session,
                                            UserSessionModel userSession, ClientSessionContext clientSessionCtx) {
        if (token.hasAudience(AUDIENCE)) {
            token.getOtherClaims().put(CLAIM, baoKey(userSession.getUser().getId()));
        }
        return token;
    }

    /** {@code p-} + die ersten 32 Hex-Zeichen von sha256(sub), wie im Bauplan. */
    static String baoKey(String subject) {
        try {
            byte[] hash = MessageDigest.getInstance("SHA-256").digest(subject.getBytes(StandardCharsets.UTF_8));
            return "p-" + HexFormat.of().formatHex(hash).substring(0, 32);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 fehlt", e);
        }
    }
}
