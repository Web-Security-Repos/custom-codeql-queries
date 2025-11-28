/**
 * @name Django Insecure SECRET_KEY Configuration
 * @description Detects hardcoded or weak Django SECRET_KEY values
 * @kind problem
 * @problem.severity error
 * @security-severity 7.8
 * @precision high
 * @id py/django-insecure-secret-key
 * @tags security
 *       external/cwe/cwe-798
 *       django
 *       cryptography
 */

import python

/**
 * Django SECRET_KEY assignments
 */
class SecretKeyAssignment extends Assignment {
  SecretKeyAssignment() {
    this.getTarget().(Name).getId() = "SECRET_KEY" and
    exists(Module m | 
      m.getName().matches("%settings%") and
      this.getScope() = m
    )
  }
  
  string getSecretValue() {
    result = this.getValue().(StringLiteral).getValue()
  }
}

/**
 * Check if secret is from environment
 */
predicate isFromEnvironment(Assignment a) {
  exists(FunctionCall call |
    a.getValue() = call and
    exists(AttributeAccess access |
      access = call.getFunc() and
      access.getObject().(Name).getId() = "os" and
      access.getName() = "getenv"
    )
  )
}

/**
 * Check if secret is weak
 */
predicate isWeakSecret(string secret) {
  // Common default/example keys
  secret.matches("%django-insecure%") or
  secret.matches("%change%me%") or
  secret.matches("%secret%key%here%") or
  secret.matches("%xxx%") or
  // Too short
  secret.length() < 30 or
  // Low entropy (repeating characters)
  secret.regexpMatch("^(.)\\1+$")
}

from SecretKeyAssignment key, string problem
where
  (not isFromEnvironment(key) and
   problem = "Django SECRET_KEY is hardcoded. Use environment variables instead") or
  (isWeakSecret(key.getSecretValue()) and
   problem = "Django SECRET_KEY appears to be weak or a default value")
select key, problem
