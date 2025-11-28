/**
 * @name API Key Exposure
 * @description Detects hardcoded API keys and insecure API key handling
 * @kind problem
 * @problem.severity error
 * @security-severity 8.5
 * @precision high
 * @id py/api-key-exposure
 * @tags security
 *       external/cwe/cwe-798
 *       api
 *       credentials
 */

import python

/**
 * API key patterns
 */
class APIKeyPattern extends StringLiteral {
  APIKeyPattern() {
    // Common API key formats
    this.getValue().regexpMatch("^[A-Za-z0-9_\\-]{32,}$") or
    this.getValue().matches("%api%key%") or
    this.getValue().matches("%apikey%") or
    this.getValue().matches("%api_key%") or
    this.getValue().matches("%bearer%") or
    this.getValue().matches("%token%")
  }
  
  predicate looksLikeRealKey() {
    // Not a placeholder
    not this.getValue().toLowerCase().matches("%example%") and
    not this.getValue().toLowerCase().matches("%test%") and
    not this.getValue().toLowerCase().matches("%demo%") and
    not this.getValue().toLowerCase().matches("%xxx%") and
    not this.getValue().toLowerCase().matches("%your%") and
    not this.getValue() = "INSERT_API_KEY_HERE" and
    // Has sufficient entropy
    this.getValue().length() > 20
  }
}

/**
 * API key assignments
 */
class APIKeyAssignment extends Assignment {
  APIKeyAssignment() {
    exists(Name name |
      name = this.getTarget() and
      name.getId().toLowerCase().matches("%api%key%") or
      name.getId().toLowerCase().matches("%apikey%") or
      name.getId().toLowerCase().matches("%token%") or
      name.getId().toLowerCase().matches("%secret%")
    ) and
    this.getValue() instanceof APIKeyPattern
  }
  
  string getKeyValue() {
    result = this.getValue().(StringLiteral).getValue()
  }
}

/**
 * API key in headers
 */
class APIKeyInHeader extends Assignment {
  APIKeyInHeader() {
    exists(Subscript sub |
      sub = this.getTarget() and
      sub.getObject().(Name).getId() = "headers" and
      sub.getIndex().(StringLiteral).getValue() in ["Authorization", "X-API-Key", 
                                                     "API-Key", "apikey"]
    ) and
    this.getValue() instanceof APIKeyPattern
  }
}

/**
 * Check if key is from environment
 */
predicate isFromEnvironment(Assignment a) {
  exists(CallNode call |
    call = a.getValue().getAFlowNode() and
    exists(AttributeAccess access |
      access = call.getFunc() and
      access.getObject().(Name).getId() = "os" and
      access.getName() in ["getenv", "environ"]
    )
  )
}

/**
 * Check if key is from config file
 */
predicate isFromConfig(Assignment a) {
  exists(AttributeAccess access |
    access = a.getValue() and
    access.getObject().(Name).getId() in ["config", "settings", "env"]
  )
}

from AstNode issue, string message
where
  (exists(APIKeyAssignment key |
    not isFromEnvironment(key) and
    not isFromConfig(key) and
    key.getValue().(APIKeyPattern).looksLikeRealKey() and
    issue = key and
    message = "Hardcoded API key found: '" + key.getKeyValue().prefix(20) + "...'"
  )) or
  (exists(APIKeyInHeader header |
    header.getValue().(APIKeyPattern).looksLikeRealKey() and
    issue = header and
    message = "API key directly embedded in request header"
  ))
select issue, message
