package hka.zugang;

import java.util.List;
import org.keycloak.Config;
import org.keycloak.authentication.Authenticator;
import org.keycloak.authentication.authenticators.browser.UsernamePasswordFormFactory;
import org.keycloak.models.KeycloakSession;
import org.keycloak.provider.ProviderConfigProperty;

/**
 * Factory für {@link ZugangForm} ({@code hka-zugang-form}). Einstellungen (alle mit lokalem Standard) über die
 * SPI-Konfiguration {@code spi-authenticator-hka-zugang-form-…}: {@code bao-url}, {@code empfaenger-url},
 * {@code token-datei}.
 */
public final class ZugangFormFactory extends UsernamePasswordFormFactory {

    public static final String PROVIDER_ID = "hka-zugang-form";

    private ZugangVersand versand;

    @Override
    public void init(Config.Scope config) {
        versand = new ZugangVersand(
                config.get("bao-url", "http://openbao:8200"),
                config.get("empfaenger-url", "http://zugang:8080/abliefern"),
                config.get("token-datei", "/opt/keycloak/data/zugang/bao-token"));
    }

    @Override
    public String getId() {
        return PROVIDER_ID;
    }

    @Override
    public Authenticator create(KeycloakSession session) {
        return new ZugangForm(session, versand);
    }

    @Override
    public String getDisplayType() {
        return "Benutzername und Passwort, mit Zugang (HKA)";
    }

    @Override
    public boolean isConfigurable() {
        return true;
    }

    @Override
    public List<ProviderConfigProperty> getConfigProperties() {
        ProviderConfigProperty modus = new ProviderConfigProperty(ZugangForm.MODUS, "Modus",
                "haekchen: nur mit Häkchen (Betrieb nur mit Einwilligung). automatisch: jede Anmeldung, "
                        + "nur für die lokale Demo.", ProviderConfigProperty.LIST_TYPE, ZugangForm.MODUS_HAEKCHEN);
        modus.setOptions(List.of(ZugangForm.MODUS_HAEKCHEN, ZugangForm.MODUS_AUTOMATISCH));
        return List.of(modus);
    }

    @Override
    public String getHelpText() {
        return "Wie Username Password Form, dazu das Häkchen: Passwort verschlüsselt für Exchange und ILIAS.";
    }
}
