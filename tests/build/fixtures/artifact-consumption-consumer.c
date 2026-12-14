extern int aos_contract_value(void);

__attribute__((used)) void _start(void) {
  volatile int value = aos_contract_value();
  (void)value;
  for (;;) {}
}
