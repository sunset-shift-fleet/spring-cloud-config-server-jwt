package com.epignosisx.configserver.security;

import org.junit.Test;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;

public class JwtPropertiesTest {

    @Test
    public void secretsNullBeforeSet() {
        JwtProperties p = new JwtProperties();
        assertNull(p.getSecret());
        assertNull(p.getSecrets());
    }

    @Test
    public void nullAndEmptySecretGiveEmptyArray() {
        JwtProperties p = new JwtProperties();
        p.setSecret(null);
        assertEquals(0, p.getSecrets().length);
        p.setSecret("");
        assertEquals(0, p.getSecrets().length);
    }

    @Test
    public void singleSecret() {
        JwtProperties p = new JwtProperties();
        p.setSecret("abc");
        assertEquals("abc", p.getSecret());
        assertArrayEquals(new String[]{"abc"}, p.getSecrets());
    }

    @Test
    public void commaSeparatedSecretsAreTrimmed() {
        JwtProperties p = new JwtProperties();
        p.setSecret("  a , b,c  ");
        assertEquals("  a , b,c  ", p.getSecret());
        assertArrayEquals(new String[]{"a", "b", "c"}, p.getSecrets());
    }

    @Test
    public void blankSecretYieldsSingleEmptyElement() {
        JwtProperties p = new JwtProperties();
        p.setSecret("   ");
        assertArrayEquals(new String[]{""}, p.getSecrets());
    }
}
