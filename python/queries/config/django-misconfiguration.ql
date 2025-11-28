/**
 * @name Django Security Misconfiguration
 * @description Detects insecure Django settings and missing security configurations
 * @kind problem
 * @problem.severity error
 * @security-severity 8.0
 * @precision high
 * @id py/django-misconfiguration
 * @tags security
 *       external/cwe/cwe-16
 *       django
 *       configuration
 */

import python
import semmle.python.frameworks.Django

/**
 * Django settings module
 */
class DjangoSettings extends Module {
  DjangoSettings() {
    this.getName().matches("%settings%") or
    exists(ImportStar imp | imp.getModule() = "django.conf.settings")
  }
}

/**
 * Critical Django security settings
 */
class DjangoSecuritySetting extends Assignment {
  string settingName;
  AstNode value;
  
  DjangoSecuritySetting() {
    this.getScope() = any(DjangoSettings s) and
    settingName = this.getTarget().(Name).getId() and
    value = this.getValue()
  }
  
  string getSettingName() { result = settingName }
  AstNode getSettingValue() { result = value }
}

/**
 * Insecure Django configurations
 */
class InsecureDjangoConfig extends DjangoSecuritySetting {
  string issue;
  
  InsecureDjangoConfig() {
    // DEBUG = True (covered in another query, but critical)
    (this.getSettingName() = "DEBUG" and
     this.getSettingValue().(BooleanLiteral).booleanValue() = true and
     issue = "DEBUG mode enabled in production") or
    // ALLOWED_HOSTS with wildcard
    (this.getSettingName() = "ALLOWED_HOSTS" and
     exists(ListLiteral list |
       list = this.getSettingValue() and
       list.getAnElement().(StringLiteral).getValue() = "*"
     ) and
     issue = "ALLOWED_HOSTS accepts all domains (*)") or
    // Insecure SECRET_KEY (covered elsewhere but critical)
    (this.getSettingName() = "SECRET_KEY" and
     this.getSettingValue().(StringLiteral).getValue().length() < 50 and
     issue = "SECRET_KEY is too short or insecure") or
    // CSRF disabled
    (this.getSettingName() = "CSRF_COOKIE_SECURE" and
     this.getSettingValue().(BooleanLiteral).booleanValue() = false and
     issue = "CSRF cookie not marked as secure") or
    // Session cookie not secure
    (this.getSettingName() = "SESSION_COOKIE_SECURE" and
     this.getSettingValue().(BooleanLiteral).booleanValue() = false and
     issue = "Session cookie not marked as secure") or
    // Missing HTTPS redirect
    (this.getSettingName() = "SECURE_SSL_REDIRECT" and
     this.getSettingValue().(BooleanLiteral).booleanValue() = false and
     issue = "SSL redirect disabled") or
    // HSTS disabled
    (this.getSettingName() = "SECURE_HSTS_SECONDS" and
     this.getSettingValue().(NumberLiteral).getValue() = "0" and
     issue = "HSTS disabled (SECURE_HSTS_SECONDS = 0)") or
    // X-Frame-Options not set
    (this.getSettingName() = "X_FRAME_OPTIONS" and
     this.getSettingValue().(StringLiteral).getValue() = "ALLOWALL" and
     issue = "X-Frame-Options allows all (clickjacking vulnerability)") or
    // Browser XSS filter disabled
    (this.getSettingName() = "SECURE_BROWSER_XSS_FILTER" and
     this.getSettingValue().(BooleanLiteral).booleanValue() = false and
     issue = "Browser XSS filter disabled") or
    // Content type sniffing enabled
    (this.getSettingName() = "SECURE_CONTENT_TYPE_NOSNIFF" and
     this.getSettingValue().(BooleanLiteral).booleanValue() = false and
     issue = "Content type sniffing not disabled")
  }
  
  string getIssue() { result = issue }
}

/**
 * Missing Django security settings
 */
class MissingDjangoSecuritySetting extends string {
  MissingDjangoSecuritySetting() {
    this in ["SECURE_SSL_REDIRECT", "SECURE_HSTS_SECONDS", "SECURE_HSTS_INCLUDE_SUBDOMAINS",
             "SECURE_HSTS_PRELOAD", "SESSION_COOKIE_SECURE", "SESSION_COOKIE_HTTPONLY",
             "CSRF_COOKIE_SECURE", "CSRF_COOKIE_HTTPONLY", "X_FRAME_OPTIONS",
             "SECURE_BROWSER_XSS_FILTER", "SECURE_CONTENT_TYPE_NOSNIFF"]
  }
  
  predicate isSet(DjangoSettings settings) {
    exists(DjangoSecuritySetting s |
      s.getScope() = settings and
      s.getSettingName() = this
    )
  }
  
  string getDescription() {
    this = "SECURE_SSL_REDIRECT" and result = "HTTPS redirect not configured"
    or
    this = "SECURE_HSTS_SECONDS" and result = "HSTS not configured"
    or
    this = "SESSION_COOKIE_SECURE" and result = "Session cookie 'secure' flag not set"
    or
    this = "SESSION_COOKIE_HTTPONLY" and result = "Session cookie 'httpOnly' flag not set"
    or
    this = "CSRF_COOKIE_SECURE" and result = "CSRF cookie 'secure' flag not set"
    or
    this = "X_FRAME_OPTIONS" and result = "X-Frame-Options header not configured"
    or
    this = "SECURE_CONTENT_TYPE_NOSNIFF" and result = "Content type sniffing not disabled"
  }
}

/**
 * Dangerous middleware configuration
 */
class DangerousMiddleware extends ListLiteral {
  string issue;
  
  DangerousMiddleware() {
    exists(Assignment middleware |
      middleware.getTarget().(Name).getId() = "MIDDLEWARE" and
      middleware.getValue() = this and
      (
        // SecurityMiddleware not first
        (not this.getElement(0).(StringLiteral).getValue().matches("%SecurityMiddleware%") and
         issue = "SecurityMiddleware should be first in MIDDLEWARE list") or
        // Missing important middleware
        (not exists(StringLiteral elem |
           elem = this.getAnElement() and
           elem.getValue().matches("%SecurityMiddleware%")
         ) and
         issue = "SecurityMiddleware not in MIDDLEWARE list")
      )
    )
  }
  
  string getIssue() { result = issue }
}

from AstNode vuln, string message
where
  (exists(InsecureDjangoConfig config |
     vuln = config and
     message = "Django misconfiguration: " + config.getIssue()
   )) or
  (exists(MissingDjangoSecuritySetting setting, DjangoSettings settings |
     not setting.isSet(settings) and
     vuln = settings and
     message = "Missing Django security setting: " + setting.getDescription()
   )) or
  (exists(DangerousMiddleware middleware |
     vuln = middleware and
     message = "Django middleware issue: " + middleware.getIssue()
   ))
select vuln, message
