package com.example.atlas;

@RestController
@RequestMapping("/api/v1/catalog")
public class CatalogController {
    @GetMapping("/products")
    public Object listProducts() { return null; }

    @PostMapping("/products")
    @PreAuthorize("hasRole('ADMIN')")
    public Object createProduct(@RequestBody Object req) { return null; }

    @GetMapping("/products/{productId}")
    public Object getProduct() { return null; }

    @PutMapping("/products/{productId}")
    @PreAuthorize("hasRole('ADMIN')")
    public Object updateProduct(@RequestBody Object req) { return null; }

    @DeleteMapping("/products/{productId}")
    @PreAuthorize("hasRole('ADMIN')")
    public Object deleteProduct() { return null; }

    @GetMapping("/categories")
    public Object listCategories() { return null; }

    @PostMapping("/categories")
    @PreAuthorize("hasRole('ADMIN')")
    public Object createCategory(@RequestBody Object req) { return null; }

    @GetMapping("/categories/{categoryId}")
    public Object getCategory() { return null; }
}
