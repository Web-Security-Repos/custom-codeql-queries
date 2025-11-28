/**
 * @name Missing Input Validation in Python API
 * @description Detects API endpoints that use request data without validation
 * @kind path-problem
 * @problem.severity warning
 * @security-severity 7.0
 * @precision medium
 * @id py/api-missing-input-validation
 * @tags security
 *       external/cwe/cwe-20
 *       api
 *       validation
 */

import python
import semmle.python.security.dataflow.RemoteFlowSources
import DataFlow::PathGraph

/**
 * Request data sources
 */
class APIRequestSource extends RemoteFlowSource {
  APIRequestSource() {
    // Flask request data
    exists(AttributeAccess access |
      access.getObject().(Name).getId() = "request" and
      access.getName() in ["json", "form", "args", "data", "files", "values"] and
      this.asExpr() = access
    ) or
    // FastAPI parameters
    exists(Parameter param |
      param.getAnAnnotation() != null and
      this.asExpr() = param.asName()
    )
  }
}

/**
 * Input validation tracking
 */
class UnvalidatedAPIInputConfig extends TaintTracking::Configuration {
  UnvalidatedAPIInputConfig() { this = "UnvalidatedAPIInputConfig" }
  
  override predicate isSource(DataFlow::Node source) {
    source instanceof APIRequestSource
  }
  
  override predicate isSink(DataFlow::Node sink) {
    // Database operations
    exists(MethodCallNode call |
      call.getMethodName() in ["execute", "save", "create", "update", "insert", 
                               "query", "add", "commit"] and
      sink = call.getArg(_)
    ) or
    // Direct response
    exists(CallNode call |
      call.getFunc().(Name).getId() in ["jsonify", "make_response", "Response"] and
      sink = call.getArg(0)
    ) or
    // File operations
    exists(CallNode call |
      call.getFunc().(AttributeAccess).getName() in ["write", "save"] and
      sink = call.getArg(0)
    )
  }
  
  override predicate isSanitizer(DataFlow::Node node) {
    // Validation libraries
    exists(CallNode call |
      exists(Name name |
        name.getId() in ["validate", "Schema", "Validator", "Field"] and
        call.getFunc() = name
      ) and
      node = call.getArg(0)
    ) or
    // Type conversion
    exists(CallNode call |
      call.getFunc().(Name).getId() in ["int", "float", "str", "bool"] and
      node = call.getArg(0)
    ) or
    // Manual validation
    exists(If ifStmt |
      exists(Compare comp |
        comp = ifStmt.getTest() and
        node.asExpr() = comp.getLeft()
      )
    )
  }
}

/**
 * Pydantic model usage (FastAPI)
 */
predicate usesPydanticValidation(Function f) {
  exists(Parameter p |
    p = f.getAParameter() and
    exists(p.getAnAnnotation())
  )
}

/**
 * Marshmallow/WTForms validation
 */
predicate usesValidationLibrary(Function f) {
  exists(Name name |
    name.getId() in ["validate", "load", "is_valid"] and
    name.getScope() = f
  )
}

from UnvalidatedAPIInputConfig cfg, DataFlow::PathNode source, DataFlow::PathNode sink
where
  cfg.hasFlowPath(source, sink) and
  not usesPydanticValidation(sink.getNode().getScope()) and
  not usesValidationLibrary(sink.getNode().getScope())
select sink.getNode(), source, sink,
  "API endpoint uses unvalidated input from $@", source.getNode(), "request data"
