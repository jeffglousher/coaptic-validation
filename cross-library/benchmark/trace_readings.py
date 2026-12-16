"""Published EDHOC examples and their boundaries. Keep test credentials out of deployments."""


def populate(add):
    terms = " ".join(f"{n}.{i}" for n,k in ((147,5),(148,5),(149,1)) for i in range(1,k+1))
    add("9529/1.2",terms,"Terminology","Follow the document's stated conventions.",
        "This list does not impose a test outcome.",kind="Terminology")
    add("9529/5","2735","Test and deployment operator","Never use the public example keys as operational secrets.",
        "Confine fixed inputs to isolated example verification. No live identity or deployment assurance follows.")


def context():
    passages = [
        ("1",93,98,"Example reader","The traces provide example inputs, intermediate results and outputs.",
         "An implementation can verify a subset. Establish which fields were actually compared."),
        ("2",155,176,"Signature example","Method 0 and suite 0 use signature authentication with certificates referenced by hash.",
         "Check both roles and all relevant outputs separately. Injected inputs do not test runtime selection."),
        ("3",1419,1442,"Static DH example","The second trace negotiates suite 2 and uses credentials identified by key ID.",
         "A different suite or credential representation is another profile."),
        ("3.2",1508,1516,"Responder example","The unsupported proposal leads to error 2 and a single suite 2 suggestion.",
         "Supplying the proposal directly does not verify its production at the initiator."),
        ("3.3",1520,1532,"Initiator example","The second attempt updates the proposed suites with method 3.",
         "Check selection and retry separately from the first attempt and successful later messages."),
        ("4",2566,2572,"Applicability review","The invalid traces are illustrative. Determine the applicable rule before assigning a receiver verdict.",
         "The two nominal package traces provide no coverage for these separate examples."),
    ]
    return [dict(section="9529/"+s,first=a,last=b,role=role,expectation=rule,boundary=scope)
            for s,a,b,role,rule,scope in passages]
