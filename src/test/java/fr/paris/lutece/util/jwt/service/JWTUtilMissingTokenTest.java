/*
 * Copyright (c) 2002-2018, Mairie de Paris
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 *  1. Redistributions of source code must retain the above copyright notice
 *     and the following disclaimer.
 *
 *  2. Redistributions in binary form must reproduce the above copyright notice
 *     and the following disclaimer in the documentation and/or other materials
 *     provided with the distribution.
 *
 *  3. Neither the name of 'Mairie de Paris' nor 'Lutece' nor the names of its
 *     contributors may be used to endorse or promote products derived from
 *     this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
 * AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDERS OR CONTRIBUTORS BE
 * LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 *
 * License 1.0
 */
package fr.paris.lutece.util.jwt.service;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Map;

import javax.crypto.SecretKey;

import org.junit.jupiter.api.Test;

import fr.paris.lutece.test.mocks.MockHttpServletRequest;
import io.jsonwebtoken.security.Keys;

/**
 * A request without a JWT, or with a malformed one, is refused instead of accepted or failing
 */
public class JWTUtilMissingTokenTest
{
    private static final String HEADER = "X-Lutece-JWT";
    private static final Map<String, String> CLAIMS = Map.of( "iss", "lutece" );
    private static final SecretKey KEY = Keys.hmacShaKeyFor( "0123456789abcdef0123456789abcdef".getBytes( StandardCharsets.UTF_8 ) );

    private static String unsecuredJWT( String strPayload )
    {
        Base64.Encoder encoder = Base64.getUrlEncoder( ).withoutPadding( );
        return encoder.encodeToString( "{\"alg\":\"none\"}".getBytes( StandardCharsets.UTF_8 ) ) + "."
                + encoder.encodeToString( strPayload.getBytes( StandardCharsets.UTF_8 ) ) + ".";
    }

    private static MockHttpServletRequest request( String strHeader, String strValue )
    {
        MockHttpServletRequest request = new MockHttpServletRequest( );
        if ( strHeader != null )
        {
            request.addHeader( strHeader, strValue );
        }
        return request;
    }

    @Test
    public void testUnsecuredPayloadWithTheExpectedClaims( )
    {
        assertTrue( JWTUtil.checkUnsecuredPayloadValues( request( HEADER, unsecuredJWT( "{\"iss\":\"lutece\"}" ) ), HEADER, CLAIMS ) );
        assertFalse( JWTUtil.checkUnsecuredPayloadValues( request( HEADER, unsecuredJWT( "{\"iss\":\"other\"}" ) ), HEADER, CLAIMS ) );
    }

    @Test
    public void testUnsecuredPayloadWithoutToken( )
    {
        assertFalse( JWTUtil.checkUnsecuredPayloadValues( request( null, null ), HEADER, CLAIMS ) );
    }

    @Test
    public void testUnsecuredPayloadWithAMalformedToken( )
    {
        assertFalse( JWTUtil.checkUnsecuredPayloadValues( request( HEADER, "abc" ), HEADER, CLAIMS ) );
        assertFalse( JWTUtil.checkUnsecuredPayloadValues( request( HEADER, "" ), HEADER, CLAIMS ) );
    }

    @Test
    public void testSignatureWithoutToken( )
    {
        assertFalse( JWTUtil.checkSignature( request( null, null ), HEADER, KEY ) );
        assertFalse( JWTUtil.checkSignature( request( "Authorization", "Bearer " ), HEADER, KEY ) );
        assertFalse( JWTUtil.checkSignature( (String) null, KEY ) );
    }

    @Test
    public void testSignedPayload( )
    {
        String strToken = JWTUtil.buildBase64JWT( CLAIMS, null, "HS256", KEY );
        assertTrue( JWTUtil.checkPayloadValues( request( HEADER, strToken ), KEY, HEADER, CLAIMS ) );
        assertFalse( JWTUtil.checkPayloadValues( request( HEADER, strToken ), KEY, HEADER, Map.of( "iss", "other" ) ) );
        assertFalse( JWTUtil.checkPayloadValues( request( HEADER, strToken ), KEY, HEADER, Map.of( "missing", "lutece" ) ) );
        assertFalse( JWTUtil.checkPayloadValues( request( null, null ), KEY, HEADER, CLAIMS ) );
        assertFalse( JWTUtil.checkPayloadValues( request( HEADER, "" ), KEY, HEADER, CLAIMS ) );
    }
}
