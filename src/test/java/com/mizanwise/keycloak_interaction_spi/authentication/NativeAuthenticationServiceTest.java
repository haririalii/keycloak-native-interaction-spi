package com.mizanwise.keycloak_interaction_spi.authentication;

import com.mizanwise.keycloak_interaction_spi.dto.ErrorResponse;
import jakarta.ws.rs.WebApplicationException;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;

class NativeAuthenticationServiceTest {

    @Test
    void errorResponseSetsJsonMediaType() {
        WebApplicationException exception = NativeAuthenticationService.errorResponse(
                Response.Status.BAD_REQUEST,
                "INVALID_REQUEST"
        );

        Response response = exception.getResponse();

        assertEquals(Response.Status.BAD_REQUEST.getStatusCode(), response.getStatus());
        assertEquals(MediaType.APPLICATION_JSON_TYPE, response.getMediaType());
        assertEquals(
                "INVALID_REQUEST",
                assertInstanceOf(ErrorResponse.class, response.getEntity()).getError()
        );
    }
}
