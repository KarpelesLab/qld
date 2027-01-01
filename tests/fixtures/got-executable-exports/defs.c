int qld_public_data = 10;
int qld_hidden_data __attribute__((visibility("hidden"))) = 20;
int qld_local_data = 5;
int qld_unused_data;
int qld_public_fn(void) { return 7; }
