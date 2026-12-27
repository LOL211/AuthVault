package org.kush.vaultyauth.controller;

import org.kush.vaultyauth.controller.dto.ErrorDto;
import org.kush.vaultyauth.controller.dto.OAuthErrorDto;
import org.kush.vaultyauth.controller.exception.OAuthException;
import org.springframework.context.support.DefaultMessageSourceResolvable;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

@RestControllerAdvice
public class ControllerHandlerAdvice
{
    @ExceptionHandler(AccessDeniedException.class)
    public ResponseEntity<ErrorDto> handleAccessDenied(AccessDeniedException ex)
    {
        return ResponseEntity.status(HttpStatus.FORBIDDEN)
                .body(new ErrorDto("Access denied", ex.getClass().toString()));
    }

    @ExceptionHandler(Exception.class)
    public ResponseEntity<ErrorDto> handleException(Exception ex)
    {
        ErrorDto dto = new ErrorDto(ex.getMessage(), ex.getClass().toString());
        return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(dto);
    }

    @ExceptionHandler(MethodArgumentNotValidException.class)
    public ResponseEntity<ErrorDto> handleValidationException(MethodArgumentNotValidException ex)
    {
        String errorMessage = ex.getBindingResult()
                .getFieldErrors()
                .stream()
                .map(DefaultMessageSourceResolvable::getDefaultMessage)
                .findFirst()
                .orElse("Invalid value!");

        return ResponseEntity.status(HttpStatus.BAD_REQUEST)
                .body(new ErrorDto(errorMessage, ex.getClass().toString()));
    }

    @ExceptionHandler(DataIntegrityViolationException.class)
    public ResponseEntity<ErrorDto> handleSqlError(DataIntegrityViolationException ex)
    {
        return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
                .body(new ErrorDto("Internal Server Error when saving", "DB error"));
    }

    @ExceptionHandler(OAuthException.class)
    public ResponseEntity<OAuthErrorDto> handleOAuthError(OAuthException ex)
    {
        return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                .body(new OAuthErrorDto(ex.getMessage()));
    }

}
