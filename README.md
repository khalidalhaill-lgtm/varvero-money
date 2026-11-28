# VARVERO Money

The VARVERO Money demonstration runs at [www.varvero.com/money/](https://www.varvero.com/money/). It uses simulated balances and transfers. Each visitor’s demo state lives in their own browser.

## Development

The complete editable app is in the authenticated, encrypted `money-preview.pack`. The project uses Node.js 20 or later and has no npm dependencies. Supply the current preview key through standard input. For example, in Bash:

```bash
read -rsp 'Preview key: ' vm_preview_key
printf '%s' "$vm_preview_key" | node preview-bundle.cjs unpack app
```

Edit the HTML, CSS, JavaScript or assets under `app/`. To publish a new preview build:

```bash
printf '%s' "$vm_preview_key" | node preview-bundle.cjs pack app
unset vm_preview_key
node money-preview.cjs
```

Open `http://localhost:3000/money/` to test locally. Commit the new encrypted pack. The VARVERO gateway uses matching copies of the pack, the access page (money-access.html), its form script (money-access-form.js), `money-preview.cjs` and `preview-bundle.cjs`. Release the matching files to the gateway repository and deploy its normal service. To change the access key, unpack with the current key and repack with a newly generated key.

The unencrypted development directory and access key stay out of Git. Returning visitors can lock their session from the Demo mode menu.
