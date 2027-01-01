import { toBlob } from "html-to-image";
import logoUrl from "../assets/cm-logo.png";
import fontUrl from "../assets/ShareTechMono.ttf";

const WIDTH = 1920;
const HEIGHT = 1080;

const toDataUrl = async (url: string): Promise<string> => {
  const response = await fetch(url);
  if (!response.ok) throw new Error(`Failed to load ${url}`);
  const blob = await response.blob();
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(reader.result as string);
    reader.onerror = () => reject(reader.error);
    reader.readAsDataURL(blob);
  });
};

/** Renders a recap page at 1920x1080, whatever size it is on screen */
const renderImage = async (screen: HTMLElement): Promise<Blob> => {
  const [font, logo] = await Promise.all([
    toDataUrl(fontUrl),
    toDataUrl(logoUrl),
  ]);

  const offscreen = document.createElement("div");
  offscreen.className = "recap-export";
  const stage = document.createElement("div");
  stage.className = "recap";
  const copy = screen.cloneNode(true) as HTMLElement;
  for (const element of copy.querySelectorAll<HTMLElement>(".recap-logo")) {
    element.style.maskImage = `url("${logo}")`;
  }
  stage.append(copy);
  offscreen.append(stage);
  document.body.append(offscreen);

  try {
    const options = {
      width: WIDTH,
      height: HEIGHT,
      pixelRatio: 1,
      fontEmbedCSS: `@font-face { font-family: "Share Tech Mono"; src: url("${font}"); }`,
    };
    // Safari leaves out fonts and images the first time it draws them
    await toBlob(stage, options);
    const blob = await toBlob(stage, options);
    if (!blob) throw new Error("The browser returned an empty image");
    return blob;
  } finally {
    offscreen.remove();
  }
};

/** Opens the share sheet on touch devices, and downloads the image everywhere else */
export const saveRecapImage = async (screen: HTMLElement, name: string) => {
  const blob = await renderImage(screen);
  const file = new File([blob], name, { type: "image/png" });

  if (
    window.matchMedia("(pointer: coarse)").matches &&
    navigator.canShare?.({ files: [file] })
  ) {
    try {
      await navigator.share({ files: [file] });
      return;
    } catch (err) {
      // closing the share sheet is not a failure
      if (err instanceof DOMException && err.name === "AbortError") return;
    }
  }

  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = name;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
};
