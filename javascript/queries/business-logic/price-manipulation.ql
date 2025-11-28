/**
 * @name Price Manipulation Vulnerability
 * @description Detects where prices can be manipulated through user input
 * @kind path-problem
 * @problem.severity critical
 * @security-severity 8.5
 * @precision high
 * @id js/price-manipulation
 * @tags security
 *       external/cwe/cwe-639
 *       business-logic
 *       price-manipulation
 */

import javascript
import semmle.javascript.security.dataflow.RemoteFlowSources
import DataFlow::PathGraph

/**
 * Taint tracking for price manipulation
 */
class PriceManipulationConfig extends TaintTracking::Configuration {
  PriceManipulationConfig() { this = "PriceManipulationConfig" }
  
  override predicate isSource(DataFlow::Node source) {
    // User-controlled price/amount values
    exists(DataFlow::PropRead read |
      read.getBase().asExpr().(VarAccess).getName() in ["req", "request"] and
      read.getPropertyName() in ["body", "query", "params"] and
      source = read.getAPropertyRead() and
      source.asExpr().(PropAccess).getPropertyName().toLowerCase().matches([
        "%price%", "%amount%", "%cost%", "%total%", "%discount%", 
        "%quantity%", "%qty%", "%rate%", "%fee%", "%value%"
      ])
    )
  }
  
  override predicate isSink(DataFlow::Node sink) {
    // Price used in calculations or database
    exists(DataFlow::CallNode call |
      // Payment processing
      call.getMethodName() in ["charge", "processPayment", "createCharge", 
                               "capturePayment", "createInvoice"] and
      sink = call.getArgument(_)
    ) or
    // Database operations with price
    exists(DataFlow::MethodCallNode call |
      call.getMethodName() in ["save", "create", "update", "insert"] and
      exists(DataFlow::PropWrite write |
        write = call.getArgument(0).getALocalSource().getAPropertyWrite() and
        write.getPropertyName().toLowerCase().matches("%price%") and
        sink = write.getRhs()
      )
    ) or
    // Arithmetic operations
    exists(BinaryExpr expr |
      expr.getOperator() in ["+", "-", "*", "/"] and
      sink.asExpr() = expr.getAnOperand()
    )
  }
  
  override predicate isSanitizer(DataFlow::Node node) {
    // Price validation
    exists(CallExpr call |
      call.getCalleeName() in ["parseFloat", "parseInt", "Number"] and
      node = DataFlow::valueNode(call.getArgument(0))
    ) or
    // Comparison against valid range
    exists(BinaryExpr comp |
      comp.getOperator() in [">", ">=", "<", "<="] and
      comp.getAnOperand() = node.asExpr() and
      comp.getAnOperand() instanceof NumberLiteral
    ) or
    // Price from database/config
    exists(DataFlow::PropRead read |
      read.getBase().asExpr().(VarAccess).getName() in ["product", "catalog", "config"] and
      read.getPropertyName() = "price" and
      node = read
    )
  }
}

/**
 * Negative price/quantity check
 */
class NegativeValueCheck extends IfStmt {
  DataFlow::Node checkedValue;
  
  NegativeValueCheck() {
    exists(BinaryExpr comp |
      comp = this.getCondition() and
      comp.getOperator() in ["<", "<="] and
      comp.getRightOperand().(NumberLiteral).getValue() = "0" and
      checkedValue.asExpr() = comp.getLeftOperand()
    )
  }
  
  DataFlow::Node getCheckedValue() { result = checkedValue }
}

/**
 * Missing price validation
 */
predicate hasValidation(DataFlow::Node value) {
  exists(NegativeValueCheck check |
    check.getCheckedValue() = value
  ) or
  exists(CallExpr call |
    call.getCalleeName() in ["validate", "validatePrice", "checkPrice"] and
    value.asExpr() = call.getArgument(0)
  )
}

/**
 * Client-side price in hidden field
 */
class HiddenPriceField extends JSXElement {
  HiddenPriceField() {
    this.getName() = "input" and
    exists(JSXAttribute attr |
      attr = this.getAnAttribute() and
      attr.getName() = "type" and
      attr.getValue() = "hidden"
    ) and
    exists(JSXAttribute attr |
      attr = this.getAnAttribute() and
      attr.getName() = "name" and
      attr.getValue().toLowerCase().matches("%price%")
    )
  }
}

from PriceManipulationConfig cfg, DataFlow::PathNode source, DataFlow::PathNode sink
where
  cfg.hasFlowPath(source, sink) and
  not hasValidation(source.getNode())
select sink.getNode(), source, sink,
  "User-controlled price flows to payment/calculation from $@", 
  source.getNode(), "this input"
